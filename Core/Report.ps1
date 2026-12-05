function Get-Findings($Results){
 $seen=@{};foreach($r in $Results){foreach($f in @($r.Findings)){if($null -eq $f){continue};$k="$($f.Item)|$($f.Evidencia)";if(-not $seen.ContainsKey($k)){$seen[$k]=$true;$f}}}
}
function Get-ReportRoot([switch]$Create){
 $full=[IO.Path]::GetFullPath($Root);if($full -notmatch '^[A-Za-z]:\\'){throw 'Destino deve estar em unidade local.'}
 $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($full));if($drive.DriveType -notin @([IO.DriveType]::Fixed,[IO.DriveType]::Removable)){throw 'Unidade de destino nao suportada.'}
 $p=Get-Item -LiteralPath $full -Force;while($p){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Pasta do programa redirecionada; exportacao recusada.'};$p=$p.Parent}
 $dest=Join-Path $full 'Relatorios';if(Test-Path -LiteralPath $dest){$d=Get-Item -LiteralPath $dest -Force;if(-not $d.PSIsContainer -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Destino invalido ou redirecionado.'}}elseif($Create){$null=New-Item -ItemType Directory -Path $dest}else{return $null};return $dest
}
function New-ReportData {
 $results=@($script:results.Values | Sort-Object Id);$findings=@(Get-Findings $results | Sort-Object Pontos -Descending)
 [pscustomobject]@{Schema=4;Version='4.1';Computer=$env:COMPUTERNAME;Administrator=$admin;CapturedUtc=[DateTime]::UtcNow.ToString('o');StartedUtc=$script:started;Days=$Dias;TotalModules=$catalog.Count;Results=$results;Findings=$findings;Catalog=$catalog;Comparison=@($script:comparison);Notes=@('Triagem local; ausencia de alerta nao comprova seguranca.','Pontuacoes ordinais, nao probabilidades. Certificados incorporados nao constituem verificacao de confianca.','Nao inclui conteudo privado nem aquisicao forense de disco ou memoria.')}
}
function Write-Utf8([string]$Path,[string]$Content){[IO.File]::WriteAllText($Path,$Content,([Text.UTF8Encoding]::new($false)))}
function Protect-CsvValue($v){$s=[string]$v;if($s -match '^[\s\x00-\x1f]*[=+@-]' -or $s -match '^[\t\r\n]'){return "'$s"};return $s}
function Save-Report {
 if(-not $script:results.Count){Write-Host 'Execute uma coleta antes.';return}
 $dest=Get-ReportRoot -Create;$folder=Join-Path $dest ('Auditoria-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8));$null=New-Item -ItemType Directory -Path $folder
 $report=New-ReportData;$json=ConvertTo-Json -InputObject $report -Depth 12
 Write-Utf8 (Join-Path $folder 'Dados.json') $json
 $template=[IO.File]::ReadAllText((Join-Path $Root 'Templates\Relatorio.html'));$payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json));Write-Utf8 (Join-Path $folder 'Relatorio.html') ($template.Replace('__FA4_DATA__',$payload))
 $csv=@($report.Findings | ForEach-Object {[pscustomobject]@{Regra=(Protect-CsvValue $_.Rule);Nivel=(Protect-CsvValue $_.Nivel);Pontos=$_.Pontos;Confianca=(Protect-CsvValue $_.Confianca);Item=(Protect-CsvValue $_.Item);Evidencia=(Protect-CsvValue $_.Evidencia);Interpretacao=(Protect-CsvValue $_.Interpretacao);Recomendacao=(Protect-CsvValue $_.Recomendacao)}})
 if($csv.Count){$csv | Export-Csv -LiteralPath (Join-Path $folder 'Ocorrencias.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'}else{Write-Utf8 (Join-Path $folder 'Ocorrencias.csv') 'Regra;Nivel;Pontos;Confianca;Item;Evidencia;Interpretacao;Recomendacao'}
 $lines=@("Inicio UTC: $($report.StartedUtc)","Exportacao UTC: $($report.CapturedUtc)") + @($report.Results | ForEach-Object {"$($_.Id) | $($_.Status) | $($_.Seconds)s | $(@($_.Notes) -join ' / ')"});Write-Utf8 (Join-Path $folder 'Execucao.log') ($lines -join "`r`n")
 $hashes=foreach($n in @('Dados.json','Relatorio.html','Ocorrencias.csv','Execucao.log')){$hash=(Get-FileHash -LiteralPath (Join-Path $folder $n) -Algorithm SHA256).Hash;"$hash  $n"};Write-Utf8 (Join-Path $folder 'SHA256.txt') ($hashes -join "`r`n")
 Write-Host "Relatorio salvo: $folder" -ForegroundColor Green
}
function Get-RowSet($Result){$set=@{};foreach($g in @($Result.Groups)){if($null -eq $g){continue};foreach($row in @($g.Rows)){if($null -eq $row){continue};$key=([string]$g.Group)+'|'+(ConvertTo-Json -InputObject $row -Depth 9 -Compress);if($set.ContainsKey($key)){$set[$key]++}else{$set[$key]=1}}};return $set}
function Compare-Data($Old,$New){
 if($Old.Schema -ne 4 -or $New.Schema -ne 4){throw 'Esquema de relatorio incompativel.'};if($Old.Computer -ne $New.Computer){throw 'Nomes de computador diferentes; comparacao recusada.'}
 foreach($m in $catalog | Where-Object {$_.stable}){
  $a=@($Old.Results | Where-Object Id -eq $m.id);$b=@($New.Results | Where-Object Id -eq $m.id)
  if($a.Count -ne 1 -or $b.Count -ne 1 -or $a[0].Status -ne 'OK' -or $b[0].Status -ne 'OK'){[pscustomobject]@{Id=$m.id;Name=$m.name;Status='Sem cobertura comparavel';Added=0;Removed=0;Details=@()};continue}
  $x=Get-RowSet $a[0];$y=Get-RowSet $b[0];$add=0;$rem=0;$details=New-Object 'System.Collections.Generic.List[string]'
  foreach($k in $y.Keys){$delta=$y[$k]-[int]$x[$k];if($delta -gt 0){$add+=$delta;if($details.Count -lt 100){$details.Add("+ ($delta) $k")}}}
  foreach($k in $x.Keys){$delta=$x[$k]-[int]$y[$k];if($delta -gt 0){$rem+=$delta;if($details.Count -lt 100){$details.Add("- ($delta) $k")}}}
  [pscustomobject]@{Id=$m.id;Name=$m.name;Status='Comparado';Added=$add;Removed=$rem;Details=$details.ToArray()}
 }
}
function Compare-Report {
 if(-not $script:results.Count){throw 'Execute a coleta atual primeiro.'};$dest=Get-ReportRoot;if(-not $dest){throw 'Nenhum relatorio salvo.'}
 $files=@(Get-ChildItem -LiteralPath $dest -Directory | Where-Object {-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)} | Sort-Object Name -Descending | ForEach-Object {$p=Join-Path $_.FullName 'Dados.json';if(Test-Path -LiteralPath $p -PathType Leaf){Get-Item -LiteralPath $p -Force}} | Where-Object {-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Length -le 64MB})
 if(-not $files.Count){throw 'Nenhum relatorio anterior valido.'};for($i=0;$i -lt $files.Count;$i++){Write-Host "$($i+1) - $($files[$i].Directory.Name)"};$n=0;if(-not [int]::TryParse((Read-Host 'Numero do relatorio anterior'),[ref]$n) -or $n -lt 1 -or $n -gt $files.Count){throw 'Selecao invalida.'}
 $selected=$files[$n-1];$manifest=Join-Path $selected.Directory.FullName 'SHA256.txt';$mf=Get-Item -LiteralPath $manifest -Force;if($mf.Attributes -band [IO.FileAttributes]::ReparsePoint -or $mf.Length -gt 16KB){throw 'Manifesto invalido.'};$expected=@(Get-Content -LiteralPath $manifest | Where-Object {$_ -match '^[A-Fa-f0-9]{64}  Dados\.json$'});if($expected.Count -ne 1 -or (Get-FileHash -LiteralPath $selected.FullName -Algorithm SHA256).Hash -ne $expected[0].Substring(0,64)){throw 'Hash de Dados.json divergente ou ausente.'};$old=Get-Content -LiteralPath $selected.FullName -Raw -Encoding UTF8 | ConvertFrom-Json;$script:comparison=@(Compare-Data $old (New-ReportData));$script:comparison | Format-Table Id,Name,Status,Added,Removed -AutoSize | Out-Host
 Write-Host 'Mudancas de linha aparecem como remocao + adicao. Mesmo hostname nao garante identidade da maquina. Salve novo relatorio para incluir a comparacao.'
}
