# Local build overlay. Keep the names of the Go replacements, but record their
# paths relative to the generated go.mod. Do not modify Go's shared module cache.
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$true
$root=$PSScriptRoot
$work=Join-Path $root '.tools/mobile-staging'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$savedTemp=$env:TEMP
$savedTmp=$env:TMP
Push-Location "$root/AndroidLibXrayLite"
try {
    $env:TEMP=$work
    $env:TMP=$work
    go mod download golang.org/x/mobile
    $pinned=go list -m -f '{{.Dir}}' golang.org/x/mobile
    if(!$pinned){throw 'Module source unavailable'}
    $local=Join-Path $work 'tool-src'
    $sourceDir=Join-Path $local 'cmd/gomobile'
    New-Item -ItemType Directory -Force $sourceDir |Out-Null
    foreach($dir in 'cmd/gomobile','internal/binres','internal/sdkpath'){
        New-Item -ItemType Directory -Force "$local/$dir"|Out-Null
        Get-ChildItem "$pinned/$dir" -File -Filter *.go | ForEach-Object {
            [IO.File]::WriteAllBytes("$local/$dir/$($_.Name)",[IO.File]::ReadAllBytes($_.FullName))
        }
    }
    foreach($fileName in 'go.mod','go.sum','LICENSE'){
        [IO.File]::WriteAllBytes("$local/$fileName",[IO.File]::ReadAllBytes("$pinned/$fileName"))
    }
    $file=Join-Path $sourceDir 'bind.go'
    $src=[IO.File]::ReadAllText($file)
    $anchor='bs, err := f.Format()'
    if ($src.IndexOf($anchor) -lt 0 -or $src.IndexOf($anchor) -ne $src.LastIndexOf($anchor)) {
        throw 'Review the module writer in the selected version of gomobile'
    }
    $relative=@'
for _, replacement := range f.Replace {
    if !filepath.IsAbs(replacement.New.Path) { continue }
    value, err := filepath.Rel(dir, replacement.New.Path)
    if err != nil { return err }
    value = filepath.ToSlash(value)
    if !strings.HasPrefix(value, "../") { value = "./"+value }
    if err := f.AddReplace(replacement.Old.Path, replacement.Old.Version, value, ""); err != nil {
        return err
    }
}
bs, err := f.Format()
'@
    $bind=Join-Path $work 'relative-bind.go'
    [IO.File]::WriteAllText($bind,$src.Replace($anchor,$relative),[Text.UTF8Encoding]::new($false))
    $overlay=Join-Path $work 'overlay.json'
    $files=@{}
    $files[$file]=$bind
    [IO.File]::WriteAllText($overlay,(@{Replace=$files}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    $exe=Join-Path $work 'gomobile.exe'
    Push-Location $sourceDir
    try {
        go build -mod=readonly -trimpath "-overlay=$overlay" -o $exe .
    } finally {
        Pop-Location
    }
    $out=Join-Path $root 'v2rayNG/V2rayNG/app/libs/libv2ray.aar'
    & $exe bind -target=android -androidapi 24 -trimpath -ldflags='-s -w -buildid= -checklinkname=0' -o $out .
} finally {
    $env:TMP=$savedTmp
    $env:TEMP=$savedTemp
    Pop-Location
}
