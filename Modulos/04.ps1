Section '73 - Firewall: regras de entrada permitidas' {Table (Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Select-Object Name,DisplayName,Profile,EdgeTraversalPolicy)}

Section '74 - Firewall: perfis ativos' {Table (Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory,IPv4Connectivity,IPv6Connectivity)}

Section '75 - SMB: controle de acesso agregado' {foreach($share in Get-SmbShare | Where-Object {$_.Special -eq $false}){Table (Get-SmbShareAccess -Name $share.Name | Group-Object AccessControlType,AccessRight | Select-Object Name,Count)}}

Section '76 - Certificados raiz: validade temporal' {$e=@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object {$_.NotAfter -lt (Get-Date) -or $_.NotBefore -gt (Get-Date)});Table ($e | Select-Object Subject,Thumbprint,NotBefore,NotAfter);if($e.Count){Alert 'BAIXO' 'Certificados fora da validade temporal' "$($e.Count) certificados; isso nao prova adulteracao"}}

Section '77 - Windows Update: eventos locais' {Table (Events 'Microsoft-Windows-WindowsUpdateClient/Operational' @(19,20,25,31,34,35,43,44) 500)}

Section '78 - Energia: planos locais' {& "$env:SystemRoot\System32\powercfg.exe" /list | Out-String;if($LASTEXITCODE -ne 0){throw 'powercfg falhou'}}

Section '79 - Bateria: capacidade informada pelo firmware' {Table (Get-CimInstance -Namespace root/WMI -ClassName BatteryStaticData | Select-Object DesignedCapacity);Table (Get-CimInstance -Namespace root/WMI -ClassName BatteryFullChargedCapacity | Select-Object FullChargedCapacity)}

Section '80 - Desempenho: amostra de CPU e memoria' {Table (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor | Select-Object Name,PercentProcessorTime);Detail (Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory | Select-Object AvailableMBytes,PagesPersec,PercentCommittedBytesInUse)}

Section '81 - Desempenho: amostra de disco' {Table (Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk | Select-Object Name,PercentDiskTime,AvgDiskQueueLength,DiskReadsPersec,DiskWritesPersec)}

Section '82 - Baseline local: parametros de seguranca' {$u=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';Detail ($u | Select-Object EnableLUA,PromptOnSecureDesktop,ConsentPromptBehaviorAdmin);if($u.PromptOnSecureDesktop -eq 0){Alert 'BAIXO' 'UAC sem desktop seguro' 'PromptOnSecureDesktop=0'};$s=Get-SmbClientConfiguration;Detail ($s | Select-Object RequireSecuritySignature,EnableInsecureGuestLogons);if($s.EnableInsecureGuestLogons -eq $true){Alert 'MEDIO' 'SMB permite logon convidado inseguro' 'Configuracao local do cliente'}}

Section '83 - Protecao de volume do sistema' {$v=Get-BitLockerVolume -MountPoint $env:SystemDrive;Detail ($v | Select-Object MountPoint,ProtectionStatus,VolumeStatus,EncryptionMethod);if([string]$v.ProtectionStatus -eq 'Off'){Alert 'MEDIO' 'Protecao BitLocker desligada' 'Volume do sistema; pode ser escolha administrativa'}}

Section '84 - Configuracao de inicializacao do sistema' {Detail (Get-CimInstance Win32_ComputerSystem | Select-Object BootupState,AutomaticManagedPagefile,AutomaticResetCapability)}

Section '85 - Falhas de armazenamento nos eventos' {Table (Events 'System' @(7,11,51,55,129,153,157) 300 | Where-Object {$_.ProviderName -match 'disk|ntfs|stor|volmgr'})}

Section '86 - Inventario de componentes de rede' {Table (Get-NetAdapterBinding | Select-Object Name,DisplayName,ComponentID,Enabled)}

Section '87 - Configuracao de criptografia TLS local' {foreach($version in @('TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')){foreach($role in @('Client','Server')){$p="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$version\$role";if(Test-Path -LiteralPath $p){$v=Get-ItemProperty -LiteralPath $p;Table ([pscustomobject]@{Protocol=$version;Role=$role;Enabled=$v.Enabled;DisabledByDefault=$v.DisabledByDefault})}else{Table ([pscustomobject]@{Protocol=$version;Role=$role;Enabled='Default do SO';DisabledByDefault='Default do SO'})}}}}

Section '88 - Integridade: DLLs tecnicas adicionais' {foreach($n in @('advapi32.dll','crypt32.dll','bcrypt.dll','ws2_32.dll','sechost.dll','wintrust.dll')){Inspect-LocalBinary (Join-Path "$env:SystemRoot\System32" $n)}}

Section '89 - Servicos: distribuicao de estados' {Table (Get-CimInstance Win32_Service | Group-Object State,StartMode | Select-Object Name,Count)}

Section '90 - Diagnostico de atualizacao: reinicio pendente' {foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){Table ([pscustomobject]@{Indicador=$p.Split('\')[-1];Presente=(Test-Path -LiteralPath $p)})}}

Section '91 - Inventario de edicao e build local' {Detail (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object EditionID,DisplayVersion,CurrentBuildNumber,UBR,InstallationType);Write-Output 'Ciclo de suporte depende da edicao, canal, ESU e data; sem banco atualizado, nao classificado.'}

Section '92 - Inventario de mitigacoes de virtualizacao' {Detail (Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus)}

Section '93 - Configuracao de compartilhamento e assinatura SMB' {Detail (Get-SmbServerConfiguration | Select-Object RequireSecuritySignature,EnableSecuritySignature,EncryptData,RejectUnencryptedAccess,EnableSMB1Protocol)}

Section '94 - Permissoes de diretorios tecnicos selecionados' {foreach($p in @($env:SystemRoot,(Join-Path $env:SystemRoot 'System32'))){if(Test-SafeLocalFile $p -Directory){$acl=Get-Acl -LiteralPath $p;Table ([pscustomobject]@{Diretorio=$p;Regras=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])).Count;HerancaProtegida=$acl.AreAccessRulesProtected});foreach($a in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($a.AccessControlType -eq 'Allow' -and $a.IdentityReference.Value -in @('S-1-1-0','S-1-5-32-545','S-1-5-11') -and ($a.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData)){Alert 'MEDIO' 'Permissao de escrita ampla em diretorio tecnico' $p}}}}}

Section '95 - Estado de recursos de seguranca do Windows' {Table (Get-CimInstance Win32_OptionalFeature | Where-Object {$_.Name -match 'Defender|Hyper-V|Guard|SMB|Sandbox'} | Select-Object Name,InstallState)}

Section '96 - Eventos de integridade de codigo' {Table (Events 'Microsoft-Windows-CodeIntegrity/Operational' @(3033,3034,3076,3077,3089) 300)}