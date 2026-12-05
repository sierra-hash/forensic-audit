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
 $apps=foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')){if(Test-Path -LiteralPath $p){Get-ItemProperty "$p\*" | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate}}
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
