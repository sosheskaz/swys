$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$loopback = @{
    InterfaceIndex = [System.Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex
    AddressFamily = 'IPv4'
    PolicyStore = 'ActiveStore'
}
$fixture = $loopback + @{ IPAddress = '127.0.0.2'; PrefixLength = 32; Type = 'Unicast' }

$addresses = @(Get-NetIPAddress @loopback)
$primary = @($addresses | Where-Object IPAddress -eq '127.0.0.1')
if ($primary.Count -ne 1 -or $primary[0].InterfaceIndex -ne $loopback.InterfaceIndex -or
    $primary[0].AddressState -ne 'Preferred') {
    throw 'Expected a single Preferred 127.0.0.1 on the built-in IPv4 loopback.'
}
# New-NetIPAddress automatically disables DHCP on a DHCP-enabled interface.
$interfaces = @(Get-NetIPInterface @loopback)
if ($interfaces.Count -ne 1 -or $interfaces[0].InterfaceIndex -ne $loopback.InterfaceIndex -or
    $interfaces[0].Dhcp -ne 'Disabled') {
    throw 'Expected a single IPv4 loopback interface with DHCP disabled.'
}
$existing = @(Get-NetIPAddress -AddressFamily IPv4 -Type Unicast,Anycast -PolicyStore ActiveStore -IncludeAllCompartments |
    Where-Object IPAddress -eq $fixture.IPAddress)
if ($existing.Count) {
    $local = @($addresses | Where-Object IPAddress -eq $fixture.IPAddress)
    if ($existing.Count -ne 1 -or $local.Count -ne 1 -or $local[0].InterfaceIndex -ne $loopback.InterfaceIndex -or
        $local[0].AddressState -ne 'Preferred' -or $local[0].Type -ne 'Unicast') {
        throw 'An existing 127.0.0.2 is ambiguous or unsuitable for the loopback test.'
    }
    Write-Host "Reusing the Preferred 127.0.0.2 on IPv4 loopback interface $($loopback.InterfaceIndex)."
}

$matchesFixture = {
    $_.InterfaceIndex -eq $loopback.InterfaceIndex -and
        $_.IPAddress -eq $fixture.IPAddress -and $_.PrefixLength -eq $fixture.PrefixLength -and $_.Type -eq $fixture.Type
}
$receipts = @()
$added = $false
$testExitCode = 0
try {
    if ($existing.Count -eq 0) {
        # Keep this temporary address out of automatic source selection and DNS registration.
        New-NetIPAddress @fixture -SkipAsSource $true | Where-Object $matchesFixture -OutVariable receipts | Out-Null
        $added = $true

        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            $assigned = @(Get-NetIPAddress @loopback | Where-Object $matchesFixture)
            if ($assigned.Count -eq 1 -and $assigned[0].AddressState -eq 'Preferred') { break }
            if ($timer.Elapsed.TotalSeconds -ge 10) { throw '127.0.0.2/32 did not become Preferred on loopback.' }
            Start-Sleep -Milliseconds 200
        }
        Write-Host "Assigned Preferred 127.0.0.2/32 on IPv4 loopback interface $($loopback.InterfaceIndex)."
    }

    # Exercise the listener without binding an auxiliary socket to the destination.
    $env:SWYS_TEST_WINDOWS_UDP_SOURCE_ANCHOR = $null
    $testName = 'TestNetListenUDPWildcardRepliesFromRequestDestination'
    $output = go test -count=1 -v -run "^${testName}$" ./cmd/internal/commands/net
    $testExitCode = $LASTEXITCODE
    $output
    if ($testExitCode -eq 0 -and -not ($output -cmatch "^--- PASS: $testName \(")) {
        throw "Missing PASS for $testName with the registered loopback address."
    }
} finally {
    # A provider can report the new tuple before raising a terminating error.
    if ($added -or $receipts.Count) {
        try {
            $remaining = @(Get-NetIPAddress @loopback | Where-Object $matchesFixture)
            if ($remaining.Count -gt 1) { throw 'The temporary loopback tuple is ambiguous during cleanup.' }
            if ($remaining.Count -eq 1) { Remove-NetIPAddress @fixture -Confirm:$false }
            if (Get-NetIPAddress @loopback | Where-Object $matchesFixture) {
                throw 'The temporary 127.0.0.2/32 remains on loopback after removal.'
            }
            Write-Host 'Verified the temporary 127.0.0.2/32 is absent from loopback after cleanup.'
        } catch {
            if ($testExitCode -eq 0) { throw }
            Write-Error -ErrorRecord $_ -ErrorAction Continue
        }
    }
}
exit $testExitCode
