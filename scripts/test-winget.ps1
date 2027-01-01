# Install the reviewed CLI only on a disposable Windows runner.
param([Parameter(Mandatory)][string]$Manifests)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_ARCH -ne 'X64' -or !$IsWindows) {
    throw 'This test requires a fresh GitHub-hosted Windows x64 runner'
}
$version = (Get-Content "$PSScriptRoot/../package.json" -Raw | ConvertFrom-Json).version
$manifest = Join-Path $Manifests "p/Polyphonic/Chain/$version"
$client = winget --version
Write-Host "Runner WinGet: $client"

# Older clients compare 1.28 headers with their own newest embedded schema.
if ([version]($client.TrimStart('v').Split('-')[0]) -lt [version]'1.28.0') {
    $release = 'https://github.com/microsoft/winget-cli/releases/download/v1.30.320'
    $files = @{
        'DesktopAppInstaller_Dependencies.zip' = '30201a7a84d2204ec2f22729794f86f726cde5c6f33437d1e54a2bc113b500a0'
        'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle' = 'b2e5161a4e767b18965712a709ddb1b9c01e277a315deb0e125637fa2e627a3c'
    }
    foreach ($name in $files.Keys) {
        $path = Join-Path $env:RUNNER_TEMP $name
        Invoke-WebRequest "$release/$name" -OutFile $path
        if ((Get-FileHash $path).Hash -ne $files[$name]) { throw "Unexpected digest for $name" }
    }
    $deps = Join-Path $env:RUNNER_TEMP 'appinstaller-deps'
    Expand-Archive "$env:RUNNER_TEMP/DesktopAppInstaller_Dependencies.zip" $deps
    $bundle = "$env:RUNNER_TEMP/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
    Add-AppxPackage -Path $bundle -DependencyPath (Get-ChildItem "$deps/x64/*.appx").FullName
    Write-Host "Updated WinGet: $(winget --version)"
}

winget validate --manifest $manifest
winget settings --enable LocalManifestFiles
$env:CHAIN_HOME = (New-Item -ItemType Directory "$env:RUNNER_TEMP/chain-home").FullName
$install = Join-Path $env:RUNNER_TEMP 'chain-install'
winget install --manifest $manifest --scope user --location $install --disable-interactivity --accept-source-agreements --accept-package-agreements
if (!(Test-Path "$install/opentui.dll")) { throw 'Missing OpenTUI runtime' }
# Only use PATH entries WinGet persisted for the user. A link outside the
# package directory prevents the Windows loader from finding opentui.dll.
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + $env:Path
$command = (Get-Command chain.exe -CommandType Application).Source
if ($command -ne "$install\chain.exe") { throw "Unexpected command location: $command" }
$installed = (pwsh -NoProfile -Command 'chain --version') -join "`n"
if ($installed -ne $version) { throw "Expected $version, installed $installed" }
Write-Host "Installed chain $installed via $command"
$result = chain engine self-test --require-rust
Write-Host $result
$report = $result | ConvertFrom-Json
if ($report.engine -ne 'rust' -or $report.passed -ne $true -or $report.vectors -lt 18) {
    throw 'The installed Rust engine did not pass the required self-test vectors'
}
