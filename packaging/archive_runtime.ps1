param([Parameter(Mandatory=$true)][string]$Destination)

# Build-machine archive only. Never runs on a customer's computer.
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$collector = Join-Path $project '.tools\collector-runtime'
$typst = Join-Path $project '.tools\typst'
foreach ($folder in @($collector, $typst)) {
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "Missing runtime: $folder" }
}
$destinationPath = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destinationPath) { throw 'Archive destination already exists; refusing to overwrite.' }
foreach ($folder in @($collector, $typst)) {
    $runtimeRoot = (Resolve-Path -LiteralPath $folder).Path.TrimEnd('\') + '\'
    if (($destinationPath.TrimEnd('\') + '\').StartsWith($runtimeRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Archive destination must be outside all runtime source folders.'
    }
}
$destinationParent = Split-Path -Parent $destinationPath
if (-not (Test-Path -LiteralPath $destinationParent -PathType Container)) { throw 'Archive parent directory is missing.' }
$files = @()
foreach ($folder in @($collector, $typst)) {
    $root = (Resolve-Path -LiteralPath $folder).Path
    foreach ($item in Get-ChildItem -LiteralPath $root -Recurse -Force) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Runtime contains a link: $($item.FullName)" }
        if (-not $item.PSIsContainer) {
            $files += [ordered]@{ root = (Split-Path $root -Leaf); path = [IO.Path]::GetRelativePath($root, $item.FullName).Replace('\','/');
                                  size = $item.Length; sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
    }
}
New-Item -ItemType Directory -Path $destinationPath | Out-Null
$archive = Join-Path $destinationPath 'runtime.zip'
# Compress-Archive silently skips hidden files on Windows. Add the previously
# enumerated files directly so the archive includes every manifest entry.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in $files) {
        $runtimeRoot = if ($file.root -eq 'collector-runtime') { $collector } else { $typst }
        $source = Join-Path $runtimeRoot $file.path
        $entryName = $file.root + '/' + $file.path
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $package, $source, $entryName, [IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
} finally {
    $package.Dispose()
}

# Do not publish a manifest for an incomplete archive or a source that
# changed between enumeration and compression.
$package = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    if ($package.Entries.Count -ne $files.Count) { throw 'Archive entry count does not match the runtime manifest.' }
    foreach ($file in $files) {
        $entryName = $file.root + '/' + $file.path
        $entry = $package.GetEntry($entryName)
        if ($null -eq $entry -or $entry.Length -ne $file.size) { throw "Archive entry is missing or has the wrong size: $entryName" }
        $stream = $entry.Open()
        try { $entryHash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant() }
        finally { $stream.Dispose() }
        if ($entryHash -ne $file.sha256) { throw "Archive entry hash does not match the runtime manifest: $entryName" }
    }
} finally {
    $package.Dispose()
}
$record = [ordered]@{ format = 'vstacklens-runtime-archive/1'; created_at_utc = (Get-Date).ToUniversalTime().ToString('o');
    archive_sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant(); files = $files;
    constraints_sha256 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'constraints-windows.txt') -Algorithm SHA256).Hash.ToLowerInvariant() }
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $destinationPath 'runtime-manifest.json') -Encoding utf8
Write-Output "Runtime archive and SHA256 manifest: $destinationPath"
