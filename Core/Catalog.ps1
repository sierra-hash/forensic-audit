# Catalog loading and selection, compatible with Windows PowerShell 5.1.
function Read-AuditCatalog([string]$Path) {
    $raw = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop) -ErrorAction Stop
    # Windows PowerShell 5.1 emits a JSON array as one pipeline object.
    # Assign first, then explicitly enumerate its elements.
    $items = @($raw | ForEach-Object { $_ })
    if ($items.Count -ne 96) { throw "Catalogo invalido: $($items.Count) modulos; esperados 96." }
    $seen = @{}
    foreach ($item in $items) {
        if ($null -eq $item -or $null -eq $item.id -or $item.id -is [array]) { throw 'Registro de modulo invalido.' }
        $id = 0; $timeout = 0
        if (-not [int]::TryParse([string]$item.id, [ref]$id) -or $id -lt 1 -or $id -gt 96 -or $seen.ContainsKey($id)) { throw 'ID de modulo invalido ou duplicado.' }
        if (-not [int]::TryParse([string]$item.timeout, [ref]$timeout) -or $timeout -lt 1 -or $timeout -gt 3600) { throw "Timeout invalido no modulo $id." }
        if ([string]::IsNullOrWhiteSpace([string]$item.name) -or $item.stable -isnot [bool]) { throw "Metadados invalidos no modulo $id." }
        $seen[$id] = $true
    }
    foreach ($item in $items) { $item }
}
function Select-AuditModules($Catalog, $Ids, [hashtable]$Cached) {
    $index = @{}
    foreach ($item in $Catalog) { $index[[int]$item.id] = $item }
    foreach ($id in @($Ids | Sort-Object -Unique)) {
        $n = [int]$id
        if (-not $index.ContainsKey($n)) { throw "Modulo $n ausente do catalogo." }
        if (-not $Cached.ContainsKey($n)) { $index[$n] }
    }
}
