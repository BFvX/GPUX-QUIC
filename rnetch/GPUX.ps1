[CmdletBinding()]
param([ValidateSet('Start','Run','Stop','Status','Check')][string]$Action='Status')
$ErrorActionPreference='Stop'
$work=$PSScriptRoot
$dir=Join-Path $PSScriptRoot 'native'
$core=Join-Path $dir 'rnetch.exe'
$config=Join-Path $work 'bf6-isif.xml'
$log=Join-Path $work 'session.log'
$metrics=Join-Path $work 'metrics.json'
$stopPath=Join-Path $work 'stop.request'
$sc=Join-Path $env:SystemRoot 'System32\sc.exe'
function Write-GpuxLog([string]$Line) {
    Add-Content -LiteralPath $log -Value ("{0:s} {1}" -f (Get-Date),($Line -replace '(?i)[a-f0-9]{48,}','[redacted]')) -Encoding UTF8
}
function Get-GpuxInterface {
    $adapters=@(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.ifIndex })
    $routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
        Where-Object { $adapters -contains $_.InterfaceIndex -and $_.NextHop -ne '0.0.0.0' } |
        Sort-Object @{Expression={ [int]$_.RouteMetric+[int]$_.InterfaceMetric }},InterfaceIndex)
    if(!$routes.Count){throw 'A physical IPv4 uplink with a gateway is required. No route was changed.'}
    return [uint32]$routes[0].InterfaceIndex
}
function Test-ExpectedFile([string]$file,[string]$hash){
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $hash) {throw "Unexpected file: $file"}
}
if ($Action -eq 'Status'){
    Get-Process -Name rnetch,sing-box,v2rayN -ErrorAction SilentlyContinue | Format-Table ProcessName,Id,StartTime
    if(Test-Path -LiteralPath $log){Get-Content -LiteralPath $log -Tail 6}
    if(Test-Path -LiteralPath $metrics){Get-Content -LiteralPath $metrics -Tail 1}
    return
}
if ($Action -eq 'Stop'){
    Set-Content -LiteralPath $stopPath -Value 'stop' -Encoding ASCII
    Write-Output 'Stop requested for this BF6 session.'
    return
}
$iface=Get-GpuxInterface
    Test-ExpectedFile $core 'd921c3cd2730154d235b4a92e33357a8fdaebca406a058baddb8e0d534553f3f'
    Test-ExpectedFile (Join-Path $dir 'nfapi.dll') 'F0519B24F076F52F12353D955EF89863963B5988130233673F2F4A4445E842CC'
    $driverHash='4AF6F672119F4F13E33B8914630EEDEA97D299B5C92C2105A4015DD0CA6E933E'
    Test-ExpectedFile (Join-Path $dir 'nfdriver.sys') $driverHash
    [xml]$doc=Get-Content -LiteralPath $config -Raw
    $rules=$doc.SelectNodes('//rule')
    if($rules.Count -ne 1 -or $rules[0].name -ne 'bf6.exe' -or $rules[0].tcp -ne '0' -or $rules[0].udp -ne '1' -or $doc.config.backend.type -ne 'netfilter' -or $doc.config.udp_transport.type -ne 'gpux' -or [string]::IsNullOrWhiteSpace($doc.config.gpux.host) -or $doc.config.gpux.token -eq 'GENERATE_A_PRIVATE_KEY' -or $doc.config.gpux.encryption -ne 'chacha20-poly1305'){throw 'Refusing unexpected rule or endpoint'}
if ($Action -eq 'Check') {
    & $core $config --check-config | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Invalid Rnetch configuration'}
    if((Get-AuthenticodeSignature -LiteralPath (Join-Path $dir 'nfdriver.sys')).Status -ne 'Valid'){throw 'Driver signature rejected'}
    Write-Output "PASS - executable and driver hashes, signature, bf6.exe UDP only, GPUX server, interface $iface. No driver or socket started."
    return
}
if (Get-Process -Name bf6 -ErrorAction SilentlyContinue){throw 'Close BF6 before starting this session'}
if (Get-Process -Name rnetch -ErrorAction SilentlyContinue){throw 'Rnetch is already running.'}
if ($Action -eq 'Start'){
    $shell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg='-NoLogo -NoProfile -NonInteractive -File "' + $PSCommandPath + '" -Action Run'
    $p=Start-Process -FilePath $shell -ArgumentList $arg -WorkingDirectory $work -Verb RunAs -WindowStyle Hidden -PassThru
    Write-Output "GPUX launcher started, PID $($p.Id)."
    return
}
$driverStarted=$false
$child=$null
$started=$false
try {
    Write-GpuxLog 'Preparing GPUX/2, bf6.exe UDP only'
    $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'"
    if($driver.State -ne 'Stopped' -or $driver.StartMode -ne 'Manual'){throw 'Netfilter2 is missing or already in use; leaving it alone'}
    $driverPath=$driver.PathName.Replace('\??\','').Trim('"')
    Test-ExpectedFile $driverPath $driverHash
    if((Get-AuthenticodeSignature -LiteralPath $driverPath).Status -ne 'Valid'){throw 'Invalid Netfilter driver signature'}
    if(Test-Path -LiteralPath $stopPath){Remove-Item -LiteralPath $stopPath}
    & $sc start netfilter2 |Out-Null
    if($LASTEXITCODE -ne 0){throw "Driver start failed: $LASTEXITCODE"}
    $driverStarted=$true
    for($i=0;$i -lt 25;$i++){
        if((Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'").State -eq 'Running'){break}
        Start-Sleep -Milliseconds 200
    }
    if((Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'").State -ne 'Running'){throw 'Driver not ready'}
    $si=New-Object System.Diagnostics.ProcessStartInfo
    $si.FileName=$core
    $si.WorkingDirectory=$work
    $si.Arguments='"'+$config+'"'
    $si.UseShellExecute=$false
    $si.CreateNoWindow=$true
    $si.EnvironmentVariables['RNETCH_GPUX_IPV4_IFINDEX']=[string]$iface
    Write-GpuxLog "GPUX 1.1, first authenticated UDP path. Tunnel socket uses physical IPv4 interface $iface"
    $si.RedirectStandardInput=$true
    $si.RedirectStandardOutput=$true
    $si.RedirectStandardError=$true
    if(Test-Path -LiteralPath $metrics){Copy-Item -LiteralPath $metrics -Destination ($metrics+'.previous') -Force}
    $child=[System.Diagnostics.Process]::Start($si)
    $started=$true
    $errReader=$child.StandardError.ReadToEndAsync()
    $line=$child.StandardOutput.ReadLineAsync()
    $firstMetrics=$true
    $sent=$false
    Write-GpuxLog "Rnetch PID $($child.Id) launched"
    while(!$child.HasExited){
        if (!$sent -and (Test-Path -LiteralPath $stopPath)){
            $child.StandardInput.WriteLine('')
            $child.StandardInput.Flush()
            $sent=$true
        }
        if($line.Wait(500)){
            if($null -eq $line.Result){break}
            if($line.Result -match '"type"\s*:\s*"metrics"'){
                if($line.Result -match '"udp(Up|Down)Bytes"\s*:\s*[1-9]' -or $firstMetrics){
                    [IO.File]::WriteAllText($metrics,$line.Result)
                    $firstMetrics=$false
                }
            }else{Write-GpuxLog $line.Result}
            $line=$child.StandardOutput.ReadLineAsync()
        }
    }
    $child.WaitForExit()
    if($errReader.Result){Write-GpuxLog $errReader.Result}
    Write-GpuxLog "Session exited, code $($child.ExitCode)"
}catch{
    Write-GpuxLog $_.Exception.Message
    throw
}finally{
    if($started -and !$child.HasExited){
        $child.StandardInput.Close()
        [void]$child.WaitForExit(7000)
    }
    if($driverStarted -and !(Get-Process -Name rnetch -ErrorAction SilentlyContinue)){
        & $sc stop netfilter2 | Out-Null
        Write-GpuxLog 'Released netfilter2 after session'
    }
}
