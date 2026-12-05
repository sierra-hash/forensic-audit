#requires -Version 5.1
param([Parameter(Mandatory=$true)][int]$Id,[ValidateRange(1,90)][int]$Dias=14)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='Continue'
$root=Split-Path $PSScriptRoot -Parent
$script:modules=@{};$script:rows=New-Object 'System.Collections.Generic.List[object]';$script:alertas=New-Object 'System.Collections.Generic.List[object]';$script:notes=New-Object 'System.Collections.Generic.List[string]';$script:keys=@{};$script:iocs=@{};$script:falhas=0
$script:rules=@{}
function Section($Name,[scriptblock]$Action){$script:modules[[int]($Name.Split(' ')[0])]=@{Name=$Name;Action=$Action}}
function Record-Rows($Data){
 $items=@($Data | Where-Object {$null -ne $_});if($items.Count -eq 0){return}
 if($items.Count -gt 5000){$script:notes.Add('Grupo limitado a 5000 registros.');$script:falhas++}
 $group=@($items | Select-Object -First 5000)
 $script:rows.Add([pscustomobject]@{Group=$script:rows.Count+1;Rows=$group})
}
function Table($Data){Record-Rows $Data;if($null -eq $Data){'Nenhum resultado.'}else{$Data | Format-Table -AutoSize -Wrap | Out-String -Width 220}}
function Detail($Data){Record-Rows $Data;if($null -eq $Data){'Nenhum resultado.'}else{$Data | Format-List | Out-String -Width 220}}
function GiB($n){if($null -ne $n){[math]::Round($n/1GB,2)}}
function Alert($Nivel,$Item,$Evidencia){
 $key="$Item|$Evidencia";if($script:keys.ContainsKey($key)){return};$script:keys[$key]=$true
 $rule=$script:rules[$Item];$score=switch($Nivel){'CRITICO'{90};'ALTO'{65};'MEDIO'{40};default{15}}
 if($rule){$score=$rule.score;$rid=$rule.id;$confidence=$rule.confidence;$why=$rule.why;$recommendation=$rule.recommendation}else{$rid="MOD-$Id";$confidence='Moderada';$why='Indicador heuristico; requer contexto.';$recommendation='Revisar a evidencia com o administrador.'}
 $script:alertas.Add([pscustomobject]@{Rule=$rid;Module=$Id;Nivel=$Nivel;Pontos=$score;Confianca=$confidence;Item=$Item;Evidencia=[string]$Evidencia;Interpretacao=$why;Recomendacao=$recommendation})
}
function Events($Log,$Ids,$Limit=200,$Levels=$null){
 $f=@{LogName=$Log;StartTime=(Get-Date).AddDays(-$Dias)};if($Ids){$f.Id=$Ids};if($Levels){$f.Level=$Levels}
 try{$ev=@(Get-WinEvent -FilterHashtable $f -MaxEvents $Limit -ErrorAction Stop);if($ev.Count -ge $Limit){$script:notes.Add("Limite de $Limit eventos atingido: $Log");$script:falhas++};$ev | Select-Object TimeCreated,Id,ProviderName,Level,LevelDisplayName,RecordId}
 catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){return};throw}
}
function Test-SafeLocalFile([string]$Path,[switch]$Directory){
 try{
  if($Path -notmatch '^[A-Za-z]:\\'){return $false};$full=[IO.Path]::GetFullPath($Path);$drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($full));if($drive.DriveType -ne [IO.DriveType]::Fixed){return $false}
  $item=Get-Item -LiteralPath $full -Force;if(-not $Directory -and $item.PSIsContainer){return $false};if($Directory -and -not $item.PSIsContainer){return $false}
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.Attributes -band [IO.FileAttributes]::Offline)){return $false}
  $parent=if($item.PSIsContainer){$item.Parent}else{$item.Directory};while($parent){if(($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($parent.Attributes -band [IO.FileAttributes]::Offline)){return $false};$parent=$parent.Parent};return $true
 }catch{return $false}
}
function Inspect-LocalBinary([string]$Path){
 $name=[IO.Path]::GetFileName($Path)
 try{
  if(-not (Test-SafeLocalFile $Path)){$script:notes.Add("Arquivo nao local, inacessivel ou redirecionado: $name");$script:falhas++;return}
  $item=Get-Item -LiteralPath $Path;if($item.Length -gt 256MB){$script:notes.Add("Limite de 256 MiB: $name");$script:falhas++;return}
  $before=$item.LastWriteTimeUtc;$size=$item.Length;$hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash;$after=Get-Item -LiteralPath $Path;if($after.LastWriteTimeUtc -ne $before -or $after.Length -ne $size){throw 'Arquivo mudou durante leitura'}
  # Only extract the embedded certificate; never build a trust chain or check revocation.
  $certState='Certificado incorporado nao identificado (pode haver assinatura de catalogo)';$subject=''
  try{$cert=[Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path);$subject=$cert.Subject;$certState='Certificado incorporado presente; confianca nao verificada';$cert.Reset()}catch{}
  Detail ([pscustomobject]@{Arquivo=$name;SHA256=$hash;Bytes=$size;Certificado=$certState;EditorDeclarado=$subject})
  if($script:iocs.ContainsKey($hash)){Alert 'CRITICO' 'Hash presente na lista local de indicadores' "$name / $hash"}
 }catch{$script:notes.Add("Falha de leitura de $name : $($_.Exception.Message)");$script:falhas++}
}
$status='OK';$txt='';$watch=[Diagnostics.Stopwatch]::StartNew()
try{
 foreach($r in (Get-Content -LiteralPath (Join-Path $root 'Database\Rules.json') -Raw | ConvertFrom-Json)){$script:rules[$r.item]=$r}
 foreach($line in (Get-Content -LiteralPath (Join-Path $root 'Database\indicadores-sha256.txt'))){$v=$line.Trim();if($v -match '^[A-Fa-f0-9]{64}$'){$script:iocs[$v]=$true}}
 foreach($file in (Get-ChildItem -LiteralPath (Join-Path $root 'Modulos') -Filter '*.ps1' -File | Sort-Object Name)){. $file.FullName}
 if(-not $script:modules.ContainsKey($Id)){throw "Modulo desconhecido: $Id"}
 # Stream each output so partial results are retained on exceptions.
 $lines=New-Object 'System.Collections.Generic.List[string]'
 try{& ($script:modules[$Id].Action) 6>&1 3>&1 | ForEach-Object {$lines.Add([string]$_)}}catch{$status='PARCIAL';$script:notes.Add($_.Exception.Message)}
 $txt=$lines -join "`r`n";if($script:falhas -gt 0){$status='PARCIAL'}
}catch{$status='FALHA';$script:notes.Add($_.Exception.Message)}
$watch.Stop();$result=[pscustomobject]@{Id=$Id;Status=$status;Seconds=[math]::Round($watch.Elapsed.TotalSeconds,2);Text=$txt;Groups=$script:rows.ToArray();Findings=$script:alertas.ToArray();Notes=$script:notes.ToArray()}
try{$json=ConvertTo-Json -InputObject $result -Depth 9 -Compress;$bytes=[Text.Encoding]::UTF8.GetBytes($json);[Console]::Out.WriteLine('FA4:'+ [Convert]::ToBase64String($bytes))}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 2}
