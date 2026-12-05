#requires -Version 5.1
param([ValidateSet('Menu','Rapida','Completa','Profunda')][string]$Modo='Menu',[ValidateRange(1,90)][int]$Dias=14,[ValidateRange(1,3)][int]$Paralelo=2,[switch]$Exportar)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$Root=$PSScriptRoot
. (Join-Path $Root 'Core\Catalog.ps1')
try { $catalog=@(Read-AuditCatalog (Join-Path $Root 'Database\Modules.json')) } catch { Write-Host ('FALHA AO CARREGAR CATALOGO: '+$_.Exception.Message) -ForegroundColor Red; exit 1 }
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:results=@{};$script:comparison=@();$script:started=[DateTime]::UtcNow.ToString('o')
. (Join-Path $Root 'Core\Report.ps1')
function New-Failure($Id,$Status,$Seconds,$Message){[pscustomobject]@{Id=[int]$Id;Status=$Status;Seconds=$Seconds;Text='';Groups=@();Findings=@();Notes=@([string]$Message)}}
function Start-Module($m){
 $p=New-Object Diagnostics.Process;$p.StartInfo.FileName=Join-Path $PSHOME 'powershell.exe';$p.StartInfo.Arguments='-NoLogo -NoProfile -NonInteractive -File "'+(Join-Path $Root 'Core\Worker.ps1')+'" -Id '+[int]$m.id+' -Dias '+$Dias
 $p.StartInfo.UseShellExecute=$false;$p.StartInfo.CreateNoWindow=$true;$p.StartInfo.RedirectStandardOutput=$true;$p.StartInfo.RedirectStandardError=$true
 try{if(-not $p.Start()){throw 'Falha ao iniciar processo'};$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync();[pscustomobject]@{Id=[int]$m.id;Proc=$p;Out=$stdout;Err=$stderr;Clock=[Diagnostics.Stopwatch]::StartNew();Timeout=[int]$m.timeout}}catch{$p.Dispose();throw}
}
function Stop-Worker($job){try{if(-not $job.Proc.HasExited){$job.Proc.Kill();$null=$job.Proc.WaitForExit(1000)}}catch{}finally{$job.Proc.Dispose()}}
function Finish-Module($job){
 $sec=[math]::Round($job.Clock.Elapsed.TotalSeconds,2)
 if(-not $job.Proc.HasExited){Stop-Worker $job;return (New-Failure $job.Id 'TIMEOUT' $sec 'Limite de tempo atingido; resultados deste modulo indisponiveis.')}
 try{
  if(-not $job.Out.Wait(1000) -or -not $job.Err.Wait(1000)){throw 'Saida do processo incompleta.'}
  $line=@($job.Out.Result -split "`r?`n" | Where-Object {$_ -like 'FA4:*'} | Select-Object -Last 1)
  if($job.Proc.ExitCode -ne 0 -or $line.Count -ne 1){throw ('Worker sem resultado valido. '+$job.Err.Result)}
  $raw=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line[0].Substring(4)));$result=ConvertFrom-Json -InputObject $raw
  if($result.Id -ne $job.Id -or $result.Status -notin @('OK','PARCIAL','FALHA')){throw 'Resposta do worker invalida.'}
  if($job.Err.Result.Trim()){ $result.Notes=@($result.Notes)+@($job.Err.Result.Trim());$result.Status='PARCIAL' };return $result
 }catch{return (New-Failure $job.Id 'FALHA' $sec $_.Exception.Message)}finally{$job.Proc.Dispose()}
}
function Show-Summary {
 $r=@($script:results.Values | ForEach-Object { $_ });$f=@(Get-Findings $r | Sort-Object Pontos -Descending);Write-Host "`n=== COBERTURA ===" -ForegroundColor Cyan
 Write-Host "Consultados: $($r.Count)/$($catalog.Count) | OK: $(@($r | Where-Object Status -eq 'OK').Count) | Incompletos: $(@($r | Where-Object Status -ne 'OK').Count)"
 if($r.Count -eq 0){Write-Host 'Nenhum modulo executado. Nao ha resultado de auditoria.' -ForegroundColor Yellow}
 elseif($f.Count){$f | Format-Table Nivel,Pontos,Confianca,Item,Evidencia -Wrap -AutoSize | Out-Host}
 elseif(@($r | Where-Object {$_.Status -in @('OK','PARCIAL')}).Count -eq 0){Write-Host 'Nenhuma consulta concluida. Nao ha base para avaliar achados.' -ForegroundColor Yellow}
 else{Write-Host 'Nenhum achado nas consultas realizadas.'}
 Write-Host 'Ausencia de alertas nao comprova seguranca. Pontuacao nao e probabilidade.'
}
function Run-Set($Ids){
 $selected=@(Select-AuditModules $catalog $Ids $script:results);$queue=New-Object 'System.Collections.Generic.Queue[object]';foreach($m in $selected){$queue.Enqueue($m)}
 if($queue.Count -eq 0){Write-Host 'Todos os modulos selecionados ja possuem resultados nesta sessao. Use 13 para nova coleta.' -ForegroundColor Yellow;Show-Summary;return}
 Write-Host ("Iniciando {0} modulo(s) de {1} cadastrados." -f $queue.Count,$catalog.Count) -ForegroundColor Cyan
 $active=New-Object 'System.Collections.Generic.List[object]';$done=0;$total=$queue.Count
 try{
  while($queue.Count -gt 0 -or $active.Count -gt 0){
   while($queue.Count -gt 0 -and $active.Count -lt $Paralelo){$m=$queue.Dequeue();try{$active.Add((Start-Module $m))}catch{$script:results[[int]$m.id]=New-Failure $m.id 'FALHA' 0 $_.Exception.Message;$done++}}
   foreach($job in $active.ToArray()){
    if($job.Proc.HasExited -or $job.Clock.Elapsed.TotalSeconds -ge $job.Timeout){$r=Finish-Module $job;$script:results[$job.Id]=$r;$null=$active.Remove($job);$done++;$m=$catalog | Where-Object id -eq $job.Id;Write-Host "[$done/$total] $($m.id) $($m.name) : $($r.Status) ($($r.Seconds)s)" -ForegroundColor $(if($r.Status -eq 'OK'){'Green'}else{'Yellow'})}
   };if($active.Count){Start-Sleep -Milliseconds 150}
  }
 }finally{foreach($job in $active.ToArray()){Stop-Worker $job}}
 Show-Summary
}
function Show-One([int]$Id){$r=$script:results[$Id];if($null -eq $r){Run-Set @($Id);$r=$script:results[$Id]};if($r){Write-Host "=== $Id | $($r.Status) ===" -ForegroundColor Cyan;Write-Host $r.Text;foreach($n in @($r.Notes)){Write-Host $n -ForegroundColor Yellow}}}
function Reset-Collection {$script:results.Clear();$script:comparison=@();$script:started=[DateTime]::UtcNow.ToString('o')}
$quick=@(1,2,3,5,6,9,11,14,16,17,22,23,33,44,45,47,71,80,91)
$deep=@(1..96);$complete=@($deep | Where-Object {$_ -notin @(37,53,57,59,60,69,88,94,96)})
Write-Host "FORENSIC AUDIT V4.1 | Modulos: $($catalog.Count) | Admin: $admin | Janela: $Dias dias | Paralelo: $Paralelo" -ForegroundColor Cyan
Write-Host 'Use somente em computadores proprios ou autorizados. Sem alteracoes intencionais ou consultas web. Exportacao opcional.'
if($Modo -ne 'Menu'){switch($Modo){Rapida{Run-Set $quick};Completa{Run-Set $complete};Profunda{Run-Set $deep}};if($Exportar){Save-Report};return}
while($true){
 Write-Host "`n01 Rapida | 02 Completa | 03 Profunda | 04 Seguranca | 05 Processos | 06 Rede | 07 Integridade | 08 Timeline`n09 Comparar relatorio | 10 Achados | 11 Hardware | 12 Modulo individual | 13 Nova coleta | 14 Exportar HTML/JSON | 15 Cobertura detalhada | 00 Sair" -ForegroundColor Cyan
 $choice=Read-Host 'Opcao';if($choice -match '^0\d$'){$choice=$choice.Substring(1)}
 try{switch($choice){
 '1'{Run-Set $quick};'2'{Run-Set $complete};'3'{Run-Set $deep};'4'{Run-Set @(22,23,24,25,26,27,34,35,38,40,44,45,46,51,54,56,58,61,63,68,71,73,74,76,82,83,87,92,93,94,95,96)}
 '5'{Run-Set @(16,17,37,48,89)};'6'{Run-Set @(11,12,13,54,55,56,66,73,74,75,86,93)};'7'{Run-Set @(30,37,42,65,69,70,88,96)};'8'{Run-Set @(49,50,51,53,59,60,72,77,85,96);Show-One 53}
 '9'{Compare-Report};'10'{Show-Summary};'11'{Run-Set (@(1..10)+@(64,78,79,80,81,85))}
 '12'{foreach($m in $catalog){Write-Host "$($m.id) - $($m.name)"};$n=0;if([int]::TryParse((Read-Host 'Numero'),[ref]$n) -and $n -ge 1 -and $n -le $catalog.Count){Show-One $n}else{Write-Host 'Modulo invalido'}}
 '13'{Reset-Collection;Write-Host 'Nova coleta iniciada.'};'14'{if((Read-Host 'Salvar na pasta Relatorios do programa? [S/N]') -eq 'S'){Save-Report}};'15'{foreach($m in $catalog){$r=$script:results[[int]$m.id];Write-Host "$($m.id) $($m.name): $(if($r){$r.Status}else{'NAO EXECUTADO'})"}};'0'{return};default{Write-Host 'Opcao invalida'}
 }}catch{Write-Host $_.Exception.Message -ForegroundColor Yellow; if($_.InvocationInfo.PositionMessage){Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor DarkYellow}}
}
