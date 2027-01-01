# Local fork build. Use a fresh PowerShell 7 session in this checkout.
[CmdletBinding()]
param(
    [ValidateSet('All','Windows','Server','Android','Tests')][string]$Target='All',
    [switch]$SignAndroid
)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$true
$root=$PSScriptRoot
$toolRoot=Join-Path $root '.tools'
$env:GPUX_OUTPUT=Join-Path $root 'out/rebuilt'
$env:GOTOOLCHAIN='go1.27.5'
$env:GOFLAGS='-p=5'
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_NOLOGO='1'
if(Test-Path "$toolRoot/dotnet/dotnet.exe"){
    $env:DOTNET_ROOT="$toolRoot/dotnet"
    $env:DOTNET_CLI_HOME="$toolRoot/dotnet_home"
    $env:NUGET_PACKAGES="$toolRoot/nuget"
    $env:PATH="$env:DOTNET_ROOT;$env:PATH"
}
if(Test-Path "$toolRoot/sdk"){
    $env:JAVA_HOME="$toolRoot/jdk"
    $env:ANDROID_HOME="$toolRoot/sdk"
    $env:GRADLE_USER_HOME="$toolRoot/gradle"
    $env:GOBIN="$toolRoot/gobin"
    $env:GOMOBILE="$toolRoot/gomobile"
}
if($env:JAVA_HOME){$env:PATH="$env:JAVA_HOME/bin;$env:PATH"}
if($env:GOBIN){$env:PATH="$env:GOBIN;$env:PATH"}
if(Test-Path 'C:\Program Files\Git\usr\bin\sh.exe'){$env:PATH+=';C:\Program Files\Git\usr\bin'}
$ng="$root/v2rayNG"
$android="$ng/V2rayNG"
$lib="$root/AndroidLibXrayLite"
$core="$root/Xray-core"
$win="$root/v2rayN/v2rayN"
$dest=$env:GPUX_OUTPUT
New-Item -ItemType Directory -Force $dest|Out-Null
Push-Location $root
try {
    if ($Target -in 'All','Tests') {
        Set-Location $core
        go test -count=1 ./proxy/gpux/... ./app/proxyman/outbound ./infra/conf ./main/gpux-server
        Set-Location $win
        dotnet run --project ServiceLib.Tests/ServiceLib.Tests.csproj -c Release
    }
    if ($Target -in 'All','Server') {
        Set-Location $core
        $saved=@($env:GOOS,$env:GOARCH,$env:GOAMD64,$env:CGO_ENABLED)
        try {
            $env:GOOS='linux';$env:GOARCH='amd64';$env:GOAMD64='v1';$env:CGO_ENABLED='0'
            go build -trimpath -buildvcs=false -ldflags '-s -w -buildid=' -o "$dest/gpux-stream" ./main/gpux-server
        } finally {
            $env:GOOS,$env:GOARCH,$env:GOAMD64,$env:CGO_ENABLED=$saved
        }
    }
    if ($Target -in 'All','Windows') {
        $app="$dest/v2rayN-GPUX"
        $bin="$app/bin/xray"
        New-Item -ItemType Directory -Force $bin|Out-Null
        Set-Location $core
        go build -buildvcs=false -trimpath -ldflags '-s -w -checklinkname=0' -o "$bin/xray.exe" ./main
        Set-Location $win
        dotnet publish v2rayN.Windows/v2rayN.Windows.csproj -r win-x64 -c Release --self-contained true -o "$dest/publish" -p:DebugType=None -p:DebugSymbols=false -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
        Copy-Item "$dest/publish/v2rayN.exe" $app
        Copy-Item "$root/v2rayN/LICENSE" "$app/LICENSE-v2rayN.txt"
        Copy-Item "$core/LICENSE" "$bin/LICENSE-Xray.txt"
        Copy-Item "$core/proxy/gpux/LICENSE-UDP" "$bin/LICENSE-UDP.txt"
        $wt="$ng/hev-socks5-tunnel/third-part/wintun"
        $dll="$wt/bin/amd64/wintun.dll"
        $sig=Get-AuthenticodeSignature $dll
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike 'CN=WireGuard LLC,*'){throw 'Check Wintun signature'}
        Copy-Item $dll "$bin/wintun.dll"
        Copy-Item "$wt/LICENSE.txt" "$bin/LICENSE-Wintun.txt"
        foreach($table in 'geoip.dat','geosite.dat','geoip-only-cn-private.dat'){Copy-Item -LiteralPath "$lib/assets/$table" -Destination "$app/bin/$table"}
        if(Test-Path "$root/Windows-README.txt"){Copy-Item "$root/Windows-README.txt" "$app/README.txt"}
    }
    if ($Target -in 'All','Android') {
        if (!$env:ANDROID_HOME) {throw 'Set ANDROID_HOME and JAVA_HOME.'}
        $env:ANDROID_SDK_ROOT=$env:ANDROID_HOME
        $env:NDK_HOME="$env:ANDROID_HOME/ndk/30.0.16248370"
        $env:ANDROID_NDK_HOME=$env:NDK_HOME
        $hev="$toolRoot/hevn"
        $jni="$hev/jni"
        New-Item -ItemType Directory -Path $jni -Force|Out-Null
        if(!(Test-Path "$jni/hev-socks5-tunnel")){
            New-Item -ItemType Junction -Path "$jni/hev-socks5-tunnel" -Target "$ng/hev-socks5-tunnel"|Out-Null
        }
        [IO.File]::WriteAllText("$jni/Android.mk",'include $(call all-subdir-makefiles)'+[Environment]::NewLine,[Text.Encoding]::ASCII)
        Set-Location $hev
        & "$env:NDK_HOME/ndk-build.cmd" -j5 HOST_OS=windows HOST_ARCH=x86_64 NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk 'APP_ABI=armeabi-v7a arm64-v8a x86 x86_64' APP_PLATFORM=android-24 'APP_CFLAGS=-O3 -DPKGNAME=com/v2ray/ang/service' 'APP_LDFLAGS=-Wl,--build-id=none -Wl,--hash-style=gnu'
        foreach($abi in 'arm64-v8a','armeabi-v7a','x86_64','x86'){
            New-Item -ItemType Directory -Path "$android/app/libs/$abi" -Force|Out-Null
            Copy-Item "libs/$abi/libhev-socks5-tunnel.so" "$android/app/libs/$abi/libhev-socks5-tunnel.so"
            Copy-Item "libs/$abi/hev-socks5-tunnel-bin" "$android/app/libs/$abi/libhevsockstun.so"
        }
        Set-Location $lib
        $dir=go list -m -f '{{.Dir}}' github.com/xtls/xray-core
        if ([IO.Path]::GetFullPath($dir) -ne [IO.Path]::GetFullPath($core)){throw 'Wrong core selected'}
        & "$root/RelativeMobile.ps1"
        Set-Location $android
        & .\gradlew.bat --no-daemon --max-workers=5 --console=plain :app:testPlaystoreDebugUnitTest :app:compilePlaystoreDebugKotlin :app:assemblePlaystoreDebug :app:assemblePlaystoreRelease
        if ($SignAndroid) {
            python -B "$root/sign_ng.py"
        } else {
            New-Item -ItemType Directory -Force "$dest/unsigned"|Out-Null
            Copy-Item "$android/app/build/outputs/apk/playstore/release/*.apk" "$dest/unsigned/"
        }
    }
    Write-Output "Built $Target in $dest"
} finally {
    Pop-Location
}
