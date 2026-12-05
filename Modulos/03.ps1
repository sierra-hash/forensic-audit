Section '49 - Eventos de instalacao de servicos' {Table (Events 'System' @(7045))}

Section '50 - Limpeza de registros' {foreach($log in @('System','Security')){try{$eid=if($log -eq 'System'){104}else{1102};$e=@(Events $log @($eid));Table $e;foreach($x in $e){Alert 'MEDIO' 'Evento de limpeza de log' "$log / $($x.TimeCreated)"}}catch{$script:notes.Add($_.Exception.Message);$script:falhas++}}}

Section '51 - Eventos Defender' {$e=@(Events 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5001,5007));Table $e;foreach($x in $e){if($x.Id -in @(1118,1119)){Alert 'ALTO' 'Falha de remediacao registrada pelo Defender' "$($x.TimeCreated) / $($x.Id)"}}}

Section '52 - Sysmon (se instalado)' {Table (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes)}

Section '53 - Cronologia de eventos tecnicos' {$e=@(Events 'System' @(41,104,6008,7045));try{$e+=@(Events 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5001,5007))}catch{$script:notes.Add($_.Exception.Message);$script:falhas++};Table ($e | Sort-Object TimeCreated -Descending)}

Section '54 - Area de trabalho remota' {Detail (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' | Select-Object fDenyTSConnections);Detail (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' | Select-Object UserAuthentication,SecurityLayer,MinEncryptionLevel)}

Section '55 - Compartilhamentos SMB' {Table (Get-SmbShare | Select-Object Name,Special,EncryptData,FolderEnumerationMode)}

Section '56 - Firewall regras ativas agregadas' {Table (Get-NetFirewallRule -Enabled True | Group-Object Direction,Action,Profile | Select-Object Count,Name)}

Section '57 - Certificados publicos do sistema (metadados)' {Table (Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject,NotBefore,NotAfter,Thumbprint)}

Section '58 - Estado de logs de seguranca' {Table (Get-WinEvent -ListLog 'Security','Microsoft-Windows-Windows Defender/Operational' | Select-Object LogName,IsEnabled,RecordCount,LogMode,MaximumSizeInBytes)}

Section '59 - Falhas de autenticacao agregadas' {$e=@(Events 'Security' @(4625) 1000);Table ($e | Group-Object {$_.TimeCreated.ToString('yyyy-MM-dd HH:00')} | Select-Object Count,Name);Write-Output 'Amostra limitada a 1000 eventos; nao identifica atacante.'}

Section '60 - Alteracoes administrativas (metadados)' {Table (Events 'Security' @(4720,4722,4726,4732,4733,4719,1102))}

Section '61 - Mitigacoes do sistema' {Detail (Get-ProcessMitigation -System)}

Section '62 - Estado de atualizacao local' {foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){Table ([pscustomobject]@{Indicador=$p.Split('\')[-1];Presente=(Test-Path -LiteralPath $p)})}}

Section '63 - Configuracoes de protecao Defender' {Detail (Get-MpPreference | Select-Object DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableScriptScanning,PUAProtection,EnableNetworkProtection)}

Section '64 - Estado de dispositivos problematicos' {Table (Get-CimInstance Win32_PnPEntity | Where-Object {$_.ConfigManagerErrorCode -ne 0} | Select-Object Name,ConfigManagerErrorCode,Status)}

Section '65 - Integridade de volumes' {Table (Get-CimInstance Win32_Volume | Select-Object DriveLetter,FileSystem,DirtyBitSet,Status)}

Section '66 - Adaptadores e erros de rede' {Table (Get-NetAdapterStatistics | Select-Object Name,ReceivedPacketErrors,OutboundPacketErrors,ReceivedDiscardedPackets,OutboundDiscardedPackets)}

Section '67 - Estado de virtualizacao' {Detail (Get-CimInstance Win32_ComputerSystem | Select-Object HypervisorPresent,Model,SystemType)}

Section '68 - Configuracao de protecao de credenciais (estado)' {Detail (Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | Select-Object SecurityServicesConfigured,SecurityServicesRunning,AvailableSecurityProperties)}

Section '69 - Hashes de binarios selecionados' {foreach($n in @('kernel32.dll','ntdll.dll','services.exe','winlogon.exe')){Inspect-LocalBinary (Join-Path "$env:SystemRoot\System32" $n)}}

Section '70 - Estado da lista offline de indicadores' {Write-Output "Indicadores SHA256 carregados: $($script:iocs.Count). Lista vazia nao fornece cobertura de inteligencia."}

Section '71 - Correlacao de protecoes' {$f=@(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $false});$m=Get-MpComputerStatus;if($f.Count -gt 0 -and $m.AMRunningMode -eq 'Normal' -and $m.RealTimeProtectionEnabled -eq $false){Alert 'ALTO' 'Multiplas protecoes simultaneamente reduzidas' 'Firewall e Defender; verificar politica organizacional'};Write-Output "Perfis desativados: $($f.Count); modo Defender: $($m.AMRunningMode)"}

Section '72 - Cobertura dos logs' {Table (Get-WinEvent -ListLog System,Application,Security | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes,FileSize)}