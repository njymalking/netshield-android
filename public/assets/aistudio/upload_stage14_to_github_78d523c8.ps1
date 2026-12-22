param(
    [string]$ArchivePath = (Join-Path $env:USERPROFILE 'Downloads\NetShield_stage14_github_ready.zip'),
    [string]$RepositoryUrl = 'https://github.com/njymalking/netshield-android.git',
    [string]$Workspace = (Join-Path $env:USERPROFILE 'NetShield-Stage14-Integration')
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'Git is not installed or not available in PATH. Install Git for Windows, reopen PowerShell, and run again.'
}
if (-not (Test-Path -LiteralPath $ArchivePath)) {
    throw "Archive not found: $ArchivePath`nPass its full path as the first argument."
}
if (Test-Path -LiteralPath $Workspace) {
    throw "Workspace already exists: $Workspace`nRename/delete that folder or choose another -Workspace path."
}

$extractPath = Join-Path $Workspace 'extracted'
$repoPath = Join-Path $Workspace 'netshield-android'
New-Item -ItemType Directory -Path $extractPath -Force | Out-Null
Expand-Archive -LiteralPath $ArchivePath -DestinationPath $extractPath -Force

$settingsFile = Get-ChildItem -LiteralPath $extractPath -Filter 'settings.gradle.kts' -Recurse -File | Select-Object -First 1
if (-not $settingsFile) { throw 'Could not find settings.gradle.kts inside the archive.' }
$sourcePath = $settingsFile.Directory.FullName
if (-not (Test-Path (Join-Path $sourcePath '.github\workflows\build-apk.yml'))) {
    throw 'The source folder does not contain .github/workflows/build-apk.yml.'
}

Write-Host 'Cloning the existing repository...' -ForegroundColor Cyan
git clone $RepositoryUrl $repoPath
if ($LASTEXITCODE -ne 0) { throw 'git clone failed. Check network access and GitHub credentials.' }

Push-Location $repoPath
try {
    $branch = 'stage14-build-2026-12-22'
    git switch -c $branch
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the integration branch.' }

    Write-Host 'Merging Stage 14 project files into the repository...' -ForegroundColor Cyan
    $robocopyArgs = @(
        $sourcePath, $repoPath, '/E', '/R:2', '/W:1',
        '/XD', '.git', '.gradle', 'build', '.idea',
        '/XF', 'local.properties', '.env', '*.jks', '*.keystore', '*.p12', '*.pem', '*.key'
    )
    & robocopy @robocopyArgs
    $copyExit = $LASTEXITCODE
    if ($copyExit -ge 8) { throw "Robocopy failed with exit code $copyExit." }

    git add -A
    if ($LASTEXITCODE -ne 0) { throw 'git add failed.' }
    git status --short
    git commit -m 'Integrate NetShield Stage 14 and Android CI build'
    if ($LASTEXITCODE -ne 0) { throw 'git commit failed. Configure user.name/user.email if Git requests it.' }
    git push -u origin $branch
    if ($LASTEXITCODE -ne 0) { throw 'git push failed. Complete GitHub sign-in in the Git credential prompt and retry.' }

    Write-Host ''
    Write-Host 'Stage 14 has been pushed.' -ForegroundColor Green
    Write-Host "Branch: $branch"
    Write-Host 'The GitHub Actions workflow should start automatically.'
    Write-Host 'Actions: https://github.com/njymalking/netshield-android/actions'
    Write-Host "Local repository: $repoPath"
}
finally {
    Pop-Location
}
