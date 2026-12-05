#requires -Version 5.1
$ErrorActionPreference='Stop';$root=$PSScriptRoot;$failed=0
foreach($line in Get-Content -LiteralPath (Join-Path $root 'SHA256-programa.txt')){
 if($line -notmatch '^([A-Fa-f0-9]{64})  ([A-Za-z0-9_./-]+)$'){throw 'Manifesto de programa invalido.'};$hash=$Matches[1];$name=$Matches[2];if($name.Split('/') -contains '..' -or $name.StartsWith('/')){throw 'Caminho invalido.'}
 try{$p=Join-Path $root $name;$item=Get-Item -LiteralPath $p -Force;if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Arquivo redirecionado.'};if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $hash){throw 'Hash divergente.'};Write-Host "OK $name" -ForegroundColor Green}catch{$failed++;Write-Host "FALHA $name : $($_.Exception.Message)" -ForegroundColor Yellow}
}
if($failed){throw "$failed arquivo(s) divergentes."};Write-Host 'Integridade relativa ao manifesto conferida; nao comprova autenticidade.'
