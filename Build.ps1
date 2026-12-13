param([switch]$Offline)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    function Assert-NativeResult([string]$Operation) {
        if ($LASTEXITCODE -ne 0) { throw "$Operation failed ($LASTEXITCODE)." }
    }
    $python = '.\.build\env\Scripts\python.exe'
    if (-not (Test-Path $python)) {
        python -m venv .build\env
        Assert-NativeResult 'venv'
    }
    if (-not $Offline) {
        & $python -m pip install --disable-pip-version-check --only-binary=:all: -r requirements-build.txt
        Assert-NativeResult 'pip'
    }
    & $python -B -m unittest
    Assert-NativeResult 'Tests'
    $icon = Join-Path $PSScriptRoot 'packaging\VPN-Check.ico'
    & $python -m PyInstaller --noconfirm --noconsole --noupx --onedir --name VPN-Check --icon $icon --workpath .build/work --specpath .build --distpath .build/bundle --log-level WARN app.py
    Assert-NativeResult 'PyInstaller'
    $bundle = Join-Path $PSScriptRoot '.build\bundle\VPN-Check'
    $license = & $python -c "import sys;print(sys.base_prefix)"
    Copy-Item -LiteralPath (Join-Path $license 'LICENSE.txt') -Destination "$bundle\PYTHON-LICENSE.txt"
    & $python -m zipfile -c .build/app.zip $bundle\VPN-Check.exe $bundle\_internal $bundle\PYTHON-LICENSE.txt
    Assert-NativeResult 'Package'
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /win32icon:packaging\VPN-Check.ico /resource:.build\app.zip,app.zip /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll /out:dist\VPN-Check.exe packaging\Portable.cs
    Assert-NativeResult 'Launcher'
    $file = Join-Path $PSScriptRoot 'dist\VPN-Check.exe'
    $smoke = Start-Process -FilePath $file -WindowStyle Hidden -ArgumentList '--smoke-test' -PassThru -Wait
    if ($smoke.ExitCode -ne 0) { throw "Smoke test failed ($($smoke.ExitCode))." }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  VPN-Check.exe" | Set-Content -LiteralPath "$file.sha256" -Encoding ascii
    Write-Output "Portable build verified: $file"
} finally {
    Pop-Location
}
