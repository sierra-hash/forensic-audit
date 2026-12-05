#requires -Version 5.1
param([ValidateRange(1,90)][int]$Dias=14,[ValidateSet('Menu','Rapida','Completa','Profunda')][string]$Modo='Menu')
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:modules=@{}
$script:results=@{}
$script:alertas=New-Object 'System.Collections.Generic.List[object]'
$script:keys=@{}
$script:iocs=@{}
$script:baseline=$null
$script:falhas=0
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
function Alert($Nivel,$Item,$Evidencia) {
 $key="$Item|$Evidencia"
 if(-not $script:keys.ContainsKey($key)){
  $script:keys[$key]=$true
  $score=switch($Nivel){'CRITICO'{90};'ALTO'{45};'MEDIO'{25};default{10}}
  $script:alertas.Add([pscustomobject]@{Nivel=$Nivel;Pontos=$score;Item=$Item;Evidencia=$Evidencia})
 }
}
function Section($Name,[scriptblock]$Action){$id=[int]($Name.Split(' ')[0]);$script:modules[$id]=@{Name=$Name;Action=$Action}}
function Table($Data){if($null -eq $Data){Write-Output 'Nenhum resultado.'}else{$Data | Format-Table -AutoSize -Wrap | Out-String -Width 180}}
function Detail($Data){if($null -eq $Data){Write-Output 'Nenhum resultado.'}else{$Data | Format-List | Out-String -Width 180}}
function GiB($n){if($null -ne $n){[math]::Round($n/1GB,2)}}
function Events($Log,$Ids,$Limit=200){
 $filter=@{LogName=$Log;StartTime=(Get-Date).AddDays(-$Dias)}
 if($Ids){$filter.Id=$Ids}
 try {Get-WinEvent -FilterHashtable $filter -MaxEvents $Limit -ErrorAction Stop | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName}
 catch {if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){return};throw}
}
function Show-Module([int]$Id){
 $m=$script:modules[$Id]; if(-not $m){return}
 Write-Host "`n=== $($m.Name) ===" -ForegroundColor Cyan
 if($script:results.ContainsKey($Id)){Write-Host $script:results[$Id].Text;return}
 $sw=[Diagnostics.Stopwatch]::StartNew();$status='OK';$output=''
 try {$output=(& $m.Action 6>&1 | Out-String -Width 180)} catch {$status='FALHA/PARCIAL';$output+="`n$($_.Exception.Message)";$script:falhas++}
 $sw.Stop();$script:results[$Id]=@{Text=$output;Status=$status;Seconds=[math]::Round($sw.Elapsed.TotalSeconds,2)}
 Write-Host $output
 Write-Host "[$status] $($script:results[$Id].Seconds)s" -ForegroundColor $(if($status -eq 'OK'){'DarkGreen'}else{'Yellow'})
}
function Summary {
 Write-Host "`n=== ACHADOS ===" -ForegroundColor Cyan
 Table ($script:alertas | Sort-Object Pontos -Descending) | Write-Host
 Write-Host "Consultados: $($script:results.Count)/$($script:modules.Count) | Falhas: $script:falhas"
 foreach($id in ($script:results.Keys | Sort-Object)){if($script:results[$id].Status -ne 'OK'){Write-Host "$id - $($script:modules[$id].Name): $($script:results[$id].Status)" -ForegroundColor Yellow}}
 Write-Host 'Pontuacao ordinal por achado, nao probabilidade de infeccao. Ausencia de alerta nao comprova seguranca.'
}
Section '01 - Sistema operacional' {
 $os = Get-CimInstance Win32_OperatingSystem
 Detail ($os | Select-Object CSName,Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,@{n='Uptime';e={(Get-Date)-$_.LastBootUpTime}})
 Detail (Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,SystemType,NumberOfLogicalProcessors,@{n='RAM_GiB';e={GiB $_.TotalPhysicalMemory}})
}
Section '02 - CPU' { Detail (Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,CurrentClockSpeed,LoadPercentage,VirtualizationFirmwareEnabled) }
Section '03 - Memoria' {
 Table (Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,DeviceLocator,Manufacturer,PartNumber,Speed,ConfiguredClockSpeed,@{n='GiB';e={GiB $_.Capacity}})
 Detail (Get-CimInstance Win32_OperatingSystem | Select-Object @{n='Total_GiB';e={GiB ($_.TotalVisibleMemorySize*1KB)}},@{n='Livre_GiB';e={GiB ($_.FreePhysicalMemory*1KB)}})
}
Section '04 - Placa-mae e BIOS' { Detail (Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product,Version); Detail (Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion,ReleaseDate) }
Section '05 - Video' { Detail (Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,VideoProcessor,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate,Status) }
Section '06 - Discos fisicos' { Table (Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,InterfaceType,MediaType,Status,@{n='GiB';e={GiB $_.Size}}) }
Section '07 - Saude de armazenamento' { Table (Get-PhysicalDisk | Select-Object FriendlyName,MediaType,BusType,HealthStatus,OperationalStatus,@{n='GiB';e={GiB $_.Size}}) }
Section '08 - Contadores de armazenamento' { Table (Get-PhysicalDisk | Get-StorageReliabilityCounter | Select-Object DeviceId,Temperature,Wear,PowerOnHours,ReadErrorsTotal,WriteErrorsTotal) }
Section '09 - Particoes e volumes' { Table (Get-Partition | Select-Object DiskNumber,PartitionNumber,DriveLetter,Type,@{n='GiB';e={GiB $_.Size}}); Table (Get-Volume | Select-Object DriveLetter,FileSystem,HealthStatus,@{n='Total_GiB';e={GiB $_.Size}},@{n='Livre_GiB';e={GiB $_.SizeRemaining}}) }
Section '10 - Bateria' { Detail (Get-CimInstance Win32_Battery | Select-Object Name,BatteryStatus,EstimatedChargeRemaining,EstimatedRunTime) }
Section '11 - Interfaces de rede' { Table (Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MacAddress); Get-NetIPConfiguration | Out-String -Width 180 }
Section '12 - DNS e rotas' { Table (Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses); Table (Get-NetRoute | Select-Object InterfaceAlias,DestinationPrefix,NextHop,RouteMetric) }
Section '13 - TCP e UDP locais' { Table (Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,State,OwningProcess | Sort-Object LocalPort); Table (Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess) }
Section '14 - Programas instalados' {
 $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
 $apps = foreach ($p in $paths) { Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate }
 Table ($apps | Sort-Object DisplayName,DisplayVersion -Unique)
}
Section '15 - Aplicativos da Microsoft Store (usuario atual)' { Table (Get-AppxPackage | Select-Object Name,Version,Architecture | Sort-Object Name) }
Section '16 - Processos' { Table (Get-Process | Sort-Object ProcessName | Select-Object Id,ProcessName,@{n='RAM_MiB';e={[math]::Round($_.WorkingSet64/1MB,1)}},@{n='CPU_seg';e={if ($null -ne $_.CPU){[math]::Round($_.CPU,1)}}}) }
Section '17 - Servicos' { Table (Get-CimInstance Win32_Service | Sort-Object Name | Select-Object Name,DisplayName,State,StartMode,ProcessId) }
Section '18 - Inicializacao' { Table (Get-CimInstance Win32_StartupCommand | Select-Object Name,Location,User) }
Section '19 - Tarefas agendadas' { Table (Get-ScheduledTask | Select-Object TaskPath,TaskName,State) }
Section '20 - Contas locais' { Table (Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name,Disabled,Lockout,PasswordRequired) }
Section '21 - Administradores locais' { Table (Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name,ObjectClass,PrincipalSource) }
Section '22 - Antivirus Defender' { Detail (Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,AMRunningMode,QuickScanAge,FullScanAge) }
Section '23 - Firewall' { Table (Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction) }
Section '24 - UAC' { Detail (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop) }
Section '25 - TPM' { Detail (Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerIdTxt) }
Section '26 - Secure Boot' { Write-Host "Secure Boot: $(Confirm-SecureBootUEFI)" }
Section '27 - BitLocker' { Table (Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,EncryptionMethod) }
Section '28 - Dispositivos conectados' { Table (Get-PnpDevice -PresentOnly | Select-Object Class,FriendlyName,Status | Sort-Object Class,FriendlyName) }
Section '29 - USB conectado' { Table (Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -like 'USB*'} | Select-Object Class,FriendlyName,Status) }
Section '30 - Drivers' { Table (Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceName,DriverVersion,DriverDate,DriverProviderName,IsSigned | Sort-Object DeviceName) }
Section '31 - Atualizacoes instaladas (QFE)' { Table (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID,Description,InstalledOn) }
Section '32 - Eventos de sistema e aplicativos (ultimos 7 dias)' {
 foreach ($log in @('System','Application')) {
 Write-Host "`nLog: $log (ate 40 eventos por log)" -ForegroundColor Green
 try { Table (Get-WinEvent -FilterHashtable @{LogName=$log;Level=1,2;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 40 | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName) } catch { Write-Host "Sem resultados ou acesso indisponivel: $($_.Exception.Message)" -ForegroundColor Yellow }
 }
}
Section '33 - Indicadores de diagnostico' {
 $os = Get-CimInstance Win32_OperatingSystem
 $pct = 100*(1-$os.FreePhysicalMemory/$os.TotalVisibleMemorySize)
 Write-Host ('RAM utilizada: {0:N1}%' -f $pct) -ForegroundColor $(if($pct -ge 90){'Yellow'}else{'Green'})
 foreach ($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') { if ($d.Size -gt 0) { $free=100*$d.FreeSpace/$d.Size; Write-Host ('Disco {0}: {1:N1}% livre' -f $d.DeviceID,$free) -ForegroundColor $(if($free -lt 15){'Yellow'}else{'Green'}) } }
 Write-Host 'Amarelo indica limiar de triagem, nao diagnostico conclusivo.'
}
Section '34 - Produtos de seguranca registrados' {
 Table (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState)
}
Section '35 - Politica de auditoria' { & auditpol.exe /get /category:* | Out-String -Width 180; if($LASTEXITCODE -ne 0){throw 'auditpol indisponivel'} }
Section '36 - Estado de logs' { Table (Get-WinEvent -ListLog System,Application,Security | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes,LogMode) }
Section '37 - Assinaturas e hashes dos executaveis ativos' {
 $paths = Get-Process | ForEach-Object { try { $_.Path } catch {} } | Where-Object {$_ -and $_ -match '^[A-Za-z]:\\'} | Sort-Object -Unique
 foreach($path in $paths){
  try {
   $root=[IO.Path]::GetPathRoot($path); if ((New-Object IO.DriveInfo($root)).DriveType -ne 'Fixed'){continue}
   if ((Get-Item -LiteralPath $path).Length -gt 256MB) { Write-Host 'Arquivo acima do limite de 256 MiB; omitido.'; continue }
   $sig=Get-AuthenticodeSignature -LiteralPath $path
   $hash=Get-FileHash -LiteralPath $path -Algorithm SHA256
   Detail ([pscustomobject]@{Arquivo=$path;Assinatura=$sig.Status;Editor=$sig.SignerCertificate.Subject;SHA256=$hash.Hash})
   if($script:iocs.ContainsKey($hash.Hash)){Alert 'CRITICO' 'Hash presente na lista local de indicadores' $path}
   if($sig.Status -eq 'HashMismatch'){Alert 'ALTO' 'Assinatura com hash divergente' $path}
   elseif($sig.Status -eq 'NotSigned'){Alert 'BAIXO' 'Executavel ativo sem assinatura' $path}
  } catch { Write-Host "Consulta indisponivel: $path" -ForegroundColor Yellow; $script:falhas++ }
 }
}
Section '38 - Estado de seguranca baseado em virtualizacao' { Detail (Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning) }
Section '39 - Recursos opcionais do Windows' { Table (Get-CimInstance Win32_OptionalFeature | Select-Object Name,Caption,InstallState) }
Section '40 - Configuracao SMB' { Detail (Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData); Detail (Get-SmbClientConfiguration | Select-Object RequireSecuritySignature,EnableInsecureGuestLogons) }
Section '41 - Configuracao de memoria virtual' { Table (Get-CimInstance Win32_PageFileUsage | Select-Object Name,AllocatedBaseSize,CurrentUsage,PeakUsage) }
Section '42 - Integridade de drivers' {
 $drivers=Get-CimInstance Win32_PnPSignedDriver | Where-Object {$_.IsSigned -eq $false}
 Table ($drivers | Select-Object DeviceName,DriverProviderName,DriverVersion,InfName)
 foreach($d in $drivers){Alert 'MEDIO' 'Driver declarado sem assinatura' "$($d.DeviceName) / $($d.InfName)"}
}
Section '43 - Eventos agregados por origem' {
 foreach($log in @('System','Application')){
  Write-Host "Log: $log | Ultimos $Dias dias"
  $events=Get-WinEvent -FilterHashtable @{LogName=$log;Level=1,2;StartTime=(Get-Date).AddDays(-$Dias)} -MaxEvents 2000 -ErrorAction SilentlyContinue
  Table ($events | Group-Object ProviderName,Id | Sort-Object Count -Descending | Select-Object Count,Name)
  if(@($events | Where-Object Level -eq 1).Count -ge 5){Alert 'MEDIO' 'Eventos criticos recorrentes' $log}
 }
}
Section '44 - Analise de firewall' { foreach($f in Get-NetFirewallProfile){if(-not $f.Enabled){Alert 'ALTO' 'Firewall desativado' $f.Name}} }
Section '45 - Analise de antivirus' { $m=Get-MpComputerStatus; if(-not $m.RealTimeProtectionEnabled){Alert 'MEDIO' 'Defender sem protecao em tempo real' 'Verificar antivirus de terceiros e modo passivo'}; if($m.AntivirusEnabled -and $m.AntivirusSignatureLastUpdated -lt (Get-Date).AddDays(-7)){Alert 'MEDIO' 'Assinaturas Defender antigas' "$($m.AntivirusSignatureLastUpdated)"} }
Section '46 - Analise UAC e SMB' { $u=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; if($u.EnableLUA -eq 0){Alert 'ALTO' 'UAC desativado' 'EnableLUA=0'}; $s=Get-SmbServerConfiguration; if($s.EnableSMB1Protocol){Alert 'ALTO' 'SMBv1 habilitado' 'Protocolo legado'} }
Section '47 - Analise de armazenamento' { foreach($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'){if($d.Size -gt 0 -and $d.FreeSpace/$d.Size -lt 0.15){Alert 'BAIXO' 'Pouco espaco livre' $d.DeviceID}}; foreach($d in Get-PhysicalDisk){if($d.HealthStatus -in @('Warning','Unhealthy')){Alert 'ALTO' 'Disco com estado de saude anormal' "$($d.FriendlyName): $($d.HealthStatus)"}} }

Section '48 - Arvore de processos (sem argumentos privados)' {Table (Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CreationDate | Sort-Object ParentProcessId,ProcessId)}
Section '49 - Eventos de instalacao de servicos' {Table (Events 'System' @(7045))}
Section '50 - Limpeza de registros' {$e=@(Events 'System' @(104));Table $e;foreach($x in $e){Alert 'MEDIO' 'Evento de limpeza de log do sistema' "$($x.TimeCreated)"}}
Section '51 - Eventos Defender' {$e=@(Events 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5001,5007));Table $e;foreach($x in $e){if($x.Id -in @(1118,1119)){Alert 'ALTO' 'Falha de remediacao registrada pelo Defender' "$($x.TimeCreated) / $($x.Id)"}}}
Section '52 - Sysmon (se instalado)' {Table (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes)}
Section '53 - Cronologia de eventos tecnicos' {$e=@(Events 'System' @(41,104,6008,7045));$e+=@(Events 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5001,5007));Table ($e | Sort-Object TimeCreated -Descending)}
Section '54 - Area de trabalho remota' {Detail (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' | Select-Object fDenyTSConnections);Detail (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' | Select-Object UserAuthentication,SecurityLayer,MinEncryptionLevel)}
Section '55 - Compartilhamentos SMB' {Table (Get-SmbShare | Select-Object Name,Special,EncryptData,FolderEnumerationMode)}
Section '56 - Firewall regras ativas agregadas' {Table (Get-NetFirewallRule -Enabled True | Group-Object Direction,Action,Profile | Select-Object Count,Name)}
Section '57 - Certificados publicos do sistema (metadados)' {Table (Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject,NotBefore,NotAfter,Thumbprint)}
Section '58 - Estado de logs de seguranca' {Table (Get-WinEvent -ListLog 'Security','Microsoft-Windows-Windows Defender/Operational' | Select-Object LogName,IsEnabled,RecordCount,LogMode,MaximumSizeInBytes)}
Section '59 - Falhas de autenticacao agregadas' {$e=@(Events 'Security' @(4625) 1000);Table ($e | Group-Object {$_.TimeCreated.ToString('yyyy-MM-dd HH:00')} | Select-Object Count,Name);Write-Output 'Amostra limitada a 1000 eventos; nao identifica atacante.'}
Section '60 - Alteracoes administrativas (metadados)' {Table (Events 'Security' @(4720,4722,4726,4732,4733,4719,1102))}
Section '61 - Mitigacoes do sistema' {Detail (Get-ProcessMitigation -System)}
Section '62 - Estado de atualizacao local' {foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){[pscustomobject]@{Indicador=$p.Split('\')[-1];Presente=(Test-Path $p)}}}
Section '63 - Configuracoes de protecao Defender' {Detail (Get-MpPreference | Select-Object DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableScriptScanning,PUAProtection,EnableNetworkProtection)}
Section '64 - Estado de dispositivos problematicos' {Table (Get-CimInstance Win32_PnPEntity | Where-Object {$_.ConfigManagerErrorCode -ne 0} | Select-Object Name,ConfigManagerErrorCode,Status)}
Section '65 - Integridade de volumes' {Table (Get-CimInstance Win32_Volume | Select-Object DriveLetter,FileSystem,DirtyBitSet,Status)}
Section '66 - Adaptadores e erros de rede' {Table (Get-NetAdapterStatistics | Select-Object Name,ReceivedPacketErrors,OutboundPacketErrors,ReceivedDiscardedPackets,OutboundDiscardedPackets)}
Section '67 - Estado de virtualizacao' {Detail (Get-CimInstance Win32_ComputerSystem | Select-Object HypervisorPresent,Model,SystemType)}
Section '68 - Configuracao de protecao de credenciais (estado)' {Detail (Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | Select-Object SecurityServicesConfigured,SecurityServicesRunning,AvailableSecurityProperties)}
Section '69 - Integridade de binarios tecnicos selecionados' {foreach($n in @('kernel32.dll','ntdll.dll','services.exe','winlogon.exe')){$p=Join-Path "$env:SystemRoot\System32" $n;$s=Get-AuthenticodeSignature -LiteralPath $p;$h=Get-FileHash -LiteralPath $p -Algorithm SHA256;Detail ([pscustomobject]@{Arquivo=$n;Status=$s.Status;SHA256=$h.Hash});if($s.Status -eq 'HashMismatch'){Alert 'ALTO' 'Divergencia de assinatura em binario do sistema' $n}}}
Section '70 - Estado da lista offline de indicadores' {Write-Output "Indicadores SHA256 carregados: $($script:iocs.Count). Lista vazia nao fornece cobertura de inteligencia."}
Section '71 - Correlacao de protecoes' {$f=@(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $false});$m=Get-MpComputerStatus;if($f.Count -gt 0 -and $m.AMRunningMode -eq 'Normal' -and $m.RealTimeProtectionEnabled -eq $false){Alert 'ALTO' 'Multiplas protecoes simultaneamente reduzidas' 'Firewall e Defender; verificar politica organizacional'};Write-Output "Perfis desativados: $($f.Count); modo Defender: $($m.AMRunningMode)"}
Section '72 - Cobertura dos logs' {Table (Get-WinEvent -ListLog System,Application,Security | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes,FileSize)}

$iocPath=Join-Path $PSScriptRoot 'indicadores-sha256.txt'
if(Test-Path -LiteralPath $iocPath){foreach($line in Get-Content -LiteralPath $iocPath){$v=$line.Trim();if($v -match '^[a-fA-F0-9]{64}$'){$script:iocs[$v]=$true}}}
$quick=@(1,2,3,5,6,9,11,13,14,16,17,22,23,33,44,45,47,71)
$complete=@(1..68 | Where-Object {$_ -notin @(53,57,59,60)});$complete+=@(70,71,72)
$deep=@(1..72)
function Run-Set($Ids){$i=0;foreach($id in $Ids){$i++;Write-Host "[$i/$($Ids.Count)]" -ForegroundColor DarkCyan;Show-Module $id};Summary}
function Compare-Session {
 if($null -eq $script:baseline){$script:baseline=@{};foreach($id in $script:results.Keys){$script:baseline[$id]=$script:results[$id].Text};Write-Host 'Referencia mantida apenas em memoria. Execute nova coleta para comparar.';return}
 foreach($id in ($script:results.Keys | Sort-Object)){if($script:baseline.ContainsKey($id)){if($script:baseline[$id] -cne $script:results[$id].Text){Write-Host "Alteracao textual: $($script:modules[$id].Name)"}}else{Write-Host "Novo modulo: $id"}}
 Write-Host 'Mudancas de horario, desempenho e eventos podem ser normais; comparacao textual nao e evidencia de adulteracao.'
}
Write-Host "FORENSIC AUDIT V3 | Administrador: $admin | Janela: $Dias dias" -ForegroundColor Green
if($Modo -ne 'Menu'){switch($Modo){'Rapida'{Run-Set $quick};'Completa'{Run-Set $complete};'Profunda'{Run-Set $deep}};return}
while($true){
 Write-Host "`n1 Rapida | 2 Completa | 3 Profunda | 4 Seguranca | 5 Processos | 6 Rede | 7 Integridade | 8 Timeline | 9 Comparar | 10 Achados | 11 Hardware | 12 Modulo individual | 13 Nova coleta | 0 Sair" -ForegroundColor Cyan
 $choice=Read-Host 'Opcao'
 switch($choice){
 '1'{Run-Set $quick};'2'{Run-Set $complete};'3'{Run-Set $deep};'4'{Run-Set (@(22..27)+@(34,35,38,40,44,45,46,51,54,56,58,61,63,68,71))}
 '5'{Run-Set @(16,17,37,48)};'6'{Run-Set @(11,12,13,54,55,56,66)};'7'{Run-Set @(30,37,42,65,69,70)};'8'{Run-Set @(49,50,51,53,59,60,72)};'9'{Compare-Session};'10'{Summary};'11'{Run-Set @(1..10)}
 '12'{foreach($id in ($script:modules.Keys | Sort-Object)){Write-Host $script:modules[$id].Name};$n=0;if([int]::TryParse((Read-Host 'Numero'),[ref]$n) -and $script:modules.ContainsKey($n)){Show-Module $n}else{Write-Host 'Modulo invalido'}}
 '13'{$script:results.Clear();$script:alertas.Clear();$script:keys.Clear();$script:falhas=0;Write-Host 'Cache limpo; nova coleta disponivel.'};'0'{return};default{Write-Host 'Opcao invalida'}
 }
}
