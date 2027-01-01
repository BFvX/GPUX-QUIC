#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RuntimeDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$runtime = (Resolve-Path -LiteralPath $RuntimeDirectory).ProviderPath
$dst = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../out/rebuilt/rnetch-GPUX-1.1'))
if ((Test-Path -LiteralPath $dst) -and (Get-ChildItem -LiteralPath $dst -Force)) {
    throw 'Choose a fresh build tree. Existing files are never updated in place.'
}
$expected = @{
    'nfapi.dll' = 'f0519b24f076f52f12353d955ef89863963b5988130233673f2f4a4445e842cc'
    'nfdriver.sys' = '4af6f672119f4f13e33b8914630eedea97d299b5c92c2105a4015dd0ca6e933e'
}
foreach ($name in $expected.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $runtime $name)).Hash -ne $expected[$name]) { throw "Unexpected $name" }
}
if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $runtime 'nfdriver.sys')).Status -ne 'Valid') {
    throw 'Unverified driver signature'
}
$previous = $env:RUSTFLAGS
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:RUSTFLAGS = "--remap-path-prefix=$HOME=/local"
    cargo build --release --locked --bin rnetch --example gpux_latency
    $metadata = cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc | ConvertFrom-Json
    $exe = Join-Path $metadata.target_directory 'release/rnetch.exe'
    $digest = (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
    $script = Get-Content -LiteralPath './GPUX.ps1' -Raw
    $pattern = "(?m)(Test-ExpectedFile \`$core ')[a-fA-F0-9]{64}(')"
    if ([regex]::Matches($script,$pattern).Count -ne 1) { throw 'Unexpected launcher hash slot' }
    $launcher = [regex]::Replace($script,$pattern,{param($m) $m.Groups[1].Value+$digest+$m.Groups[2].Value})
    $native = New-Item -ItemType Directory -Path "$dst/native" -Force
    Copy-Item -LiteralPath $exe -Destination $native.FullName
    foreach ($name in @('NetFilter-NOTICE.txt','NetFilter-SOURCE.json','nfapi.dll','nfdriver.sys')) {
        Copy-Item -LiteralPath (Join-Path $runtime $name) -Destination $native.FullName
    }
    Copy-Item -LiteralPath './LICENSE' -Destination "$dst/native/rnetch-LICENSE"
    Copy-Item -LiteralPath './THIRD_PARTY_NOTICES.md' -Destination $native.FullName
    foreach ($name in @('Start-BF6.cmd','Stop-BF6.cmd','Check-BF6.cmd','Status-BF6.cmd','README.md','bf6-isif.example.xml')) {
        Copy-Item -LiteralPath $name -Destination $dst
    }
    Set-Content -LiteralPath "$dst/GPUX.ps1" -Value $launcher -NoNewline -Encoding utf8BOM
    $index = foreach ($dep in $metadata.packages | Sort-Object name,version) {
        if (!$dep.source -or $dep.id -notin $metadata.resolve.nodes.id) { continue }
        $prefix = "$($dep.name)-$($dep.version)"
        if ($prefix -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.+-]*$') { throw 'Unsafe package name' }
        $files = @(Get-ChildItem -LiteralPath (Split-Path $dep.manifest_path) -File | Where-Object Name -Match '^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE)')
        if (!$files.Count) { throw "Missing license for $prefix" }
        $licenses = New-Item -ItemType Directory -Path "$dst/licenses/$prefix" -Force
        foreach ($file in $files) { Copy-Item -LiteralPath $file.FullName -Destination $licenses.FullName }
        "$prefix  $($dep.license)  $($files.Name -join ', ')"
    }
    Set-Content -LiteralPath "$dst/licenses/INDEX.txt" -Value $index -Encoding utf8
    Write-Output "rnetch SHA-256 $digest"
    Write-Output "Copied $($index.Count) dependency notices. No private profile was read."
} finally {
    $env:RUSTFLAGS = $previous
    Pop-Location
}
