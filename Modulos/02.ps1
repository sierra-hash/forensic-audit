Section '25 - TPM' { Detail (Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerIdTxt) }

Section '26 - Secure Boot' { Write-Host "Secure Boot: $(Confirm-SecureBootUEFI)" }

Section '27 - BitLocker' { Table (Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,EncryptionMethod) }

Section '28 - Dispositivos conectados' { Table (Get-PnpDevice -PresentOnly | Select-Object Class,FriendlyName,Status | Sort-Object Class,FriendlyName) }

Section '29 - USB conectado' { Table (Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -like 'USB*'} | Select-Object Class,FriendlyName,Status) }

Section '30 - Drivers' { Table (Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceName,DriverVersion,DriverDate,DriverProviderName,IsSigned | Sort-Object DeviceName) }

Section '31 - Atualizacoes instaladas (QFE)' { Table (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID,Description,InstalledOn) }

Section '32 - Eventos de sistema e aplicativos' {foreach($log in @('System','Application')){Write-Output "Log: $log";Table (Events $log $null 200 @(1,2))}}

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

Section '35 - Politica de auditoria' { & "$env:SystemRoot\System32\auditpol.exe" /get /category:* | Out-String -Width 180; if($LASTEXITCODE -ne 0){throw 'auditpol indisponivel'} }

Section '36 - Estado de logs' { Table (Get-WinEvent -ListLog System,Application,Security | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes,LogMode) }

Section '37 - Hashes de executaveis ativos (offline)' {
 $paths=@(Get-Process | ForEach-Object {try {$_.Path} catch {}} | Where-Object {$_} | Sort-Object -Unique)
 foreach($path in $paths){ Inspect-LocalBinary $path }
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

Section '43 - Eventos agregados por origem' {foreach($log in @('System','Application')){Write-Output "Log: $log";$events=@(Events $log $null 2000 @(1,2));Table ($events | Group-Object ProviderName,Id | Select-Object Count,Name);if(@($events | Where-Object Level -eq 1).Count -ge 5){Alert 'MEDIO' 'Eventos criticos recorrentes' $log}}}

Section '44 - Analise de firewall' {foreach($f in Get-NetFirewallProfile){if($f.Enabled -eq $false){Alert 'ALTO' 'Firewall desativado' ([string]$f.Name)}};Table (Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction)}

Section '45 - Analise de antivirus' {$m=Get-MpComputerStatus;Detail ($m | Select-Object AMRunningMode,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated);if($m.AMRunningMode -eq 'Normal' -and $m.RealTimeProtectionEnabled -eq $false){Alert 'MEDIO' 'Defender sem protecao em tempo real' 'Modo Normal; verificar politica e antivirus alternativo'};if($m.AntivirusEnabled -eq $true -and $m.AntivirusSignatureLastUpdated -and $m.AntivirusSignatureLastUpdated -lt (Get-Date).AddDays(-7)){Alert 'MEDIO' 'Assinaturas Defender antigas' 'Mais de sete dias'}}

Section '46 - Analise UAC e SMB' { $u=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; if($u.EnableLUA -eq 0){Alert 'ALTO' 'UAC desativado' 'EnableLUA=0'}; $s=Get-SmbServerConfiguration; if($s.EnableSMB1Protocol){Alert 'ALTO' 'SMBv1 habilitado' 'Protocolo legado'} }

Section '47 - Analise de armazenamento' { foreach($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'){if($d.Size -gt 0 -and $d.FreeSpace/$d.Size -lt 0.15){Alert 'BAIXO' 'Pouco espaco livre' $d.DeviceID}}; foreach($d in Get-PhysicalDisk){if($d.HealthStatus -in @('Warning','Unhealthy')){Alert 'ALTO' 'Disco com estado de saude anormal' "$($d.FriendlyName): $($d.HealthStatus)"}} }


Section '48 - Arvore de processos (sem argumentos privados)' {Table (Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CreationDate | Sort-Object ParentProcessId,ProcessId)}
