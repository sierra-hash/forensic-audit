#requires -Version 5.1
$ErrorActionPreference='Stop';$root=Split-Path $PSScriptRoot -Parent
$errors=New-Object 'System.Collections.Generic.List[string]'
foreach($p in Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' -File){$tokens=$null;$parse=$null;$null=[System.Management.Automation.Language.Parser]::ParseFile($p.FullName,[ref]$tokens,[ref]$parse);foreach($e in @($parse)){$errors.Add("$($p.Name): $($e.Message)")}}
if($errors.Count){$errors | Write-Host;throw 'Falha na sintaxe.'}
$Root=$root
. (Join-Path $Root 'Core\Catalog.ps1')
$catalog=@(Read-AuditCatalog (Join-Path $Root 'Database\Modules.json'))
. (Join-Path $Root 'Core\Report.ps1')
if($catalog.Count -ne 96 -or @($catalog.id | Sort-Object -Unique).Count -ne 96){throw 'Catalogo invalido'}
$deep=@(Select-AuditModules $catalog (1..96) @{})
if($deep.Count -ne 96 -or $deep[0].id -ne 1 -or $deep[-1].id -ne 96){throw 'Regressao: selecao profunda invalida.'}
foreach($m in $catalog){$null=[int]$m.id}
$cached=@{1=$true;2=$true}
$remaining=@(Select-AuditModules $catalog @(1,2,3,3,4) $cached)
if($remaining.Count -ne 2 -or $remaining[0].id -ne 3 -or $remaining[1].id -ne 4){throw 'Regressao: cache ou duplicacao.'}
$rejected=$false;try{ $null=Select-AuditModules $catalog @(97) @{} }catch{$rejected=$true}
if(-not $rejected){throw 'Regressao: ID desconhecido aceito.'}
if((Protect-CsvValue '=1+1') -ne "'=1+1"){throw 'Protecao CSV falhou'}
$a=[pscustomobject]@{Id=14;Status='OK';Groups=@([pscustomobject]@{Group=1;Rows=@([pscustomobject]@{Name='A'},[pscustomobject]@{Name='B'})})}
$b=[pscustomobject]@{Id=14;Status='OK';Groups=@([pscustomobject]@{Group=1;Rows=@([pscustomobject]@{Name='B'},[pscustomobject]@{Name='C'})})}
$x=[pscustomobject]@{Schema=4;Computer='TEST';Results=@($a)};$y=[pscustomobject]@{Schema=4;Computer='TEST';Results=@($b)}
$c=@(Compare-Data $x $y | Where-Object Id -eq 14);if($c.Count -ne 1 -or $c[0].Added -ne 1 -or $c[0].Removed -ne 1){throw 'Comparacao falhou'}
Write-Host 'Validacao de sintaxe, catalogo, selecao, cache, comparacao e CSV concluidos.' -ForegroundColor Green
