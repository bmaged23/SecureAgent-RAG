<#
Free disk space on C: taken by WSL (Ubuntu) and Docker Desktop.

What it does, in order:
  1. Shows free space on C: and the size of the WSL / Docker disk files.
  2. (optional, -DockerPrune) Deletes ALL Docker images, containers, volumes and build cache.
  3. Cleans package caches inside WSL and trims the WSL disk (fstrim).
  4. Shuts WSL and Docker Desktop down, then compacts ext4.vhdx and docker_data.vhdx with diskpart.
  5. Turns on sparse mode for the WSL disk so it shrinks by itself in future.
  6. Shows free space again.

Run from a Windows PowerShell opened AS ADMINISTRATOR (not from inside WSL):
  powershell -ExecutionPolicy Bypass -File .\free-c-drive.ps1 -DryRun          # only shows what it would do
  powershell -ExecutionPolicy Bypass -File .\free-c-drive.ps1 -DockerPrune     # full clean-up, asks first
  powershell -ExecutionPolicy Bypass -File .\free-c-drive.ps1 -DockerPrune -Yes   # no question asked

WARNING: this ends every running WSL session (including Claude Code) and stops Docker Desktop.
Your files inside WSL are not touched; only caches and unused disk blocks are removed.
#>
param(
    [string]$Distro = "Ubuntu",
    [switch]$DockerPrune,
    [switch]$DryRun,
    [switch]$Yes
)

$ErrorActionPreference = "Continue"

function Say($m)  { Write-Host $m -ForegroundColor Cyan }
function Warn($m) { Write-Host $m -ForegroundColor Yellow }
function Free-GB  { [math]::Round((Get-PSDrive C).Free / 1GB, 2) }
function Run($desc, [scriptblock]$sb) {
    if ($DryRun) { Write-Host "[dry-run] $desc" -ForegroundColor DarkGray; return }
    Say $desc
    & $sb
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $DryRun) {
    Warn "Open PowerShell as Administrator (right-click -> Run as administrator) and run this again. diskpart needs it."
    exit 1
}

# ---- locate the disk files -------------------------------------------------
$wslVhdx = $null
Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue | ForEach-Object {
    $k = Get-ItemProperty $_.PSPath
    if ($k.DistributionName -eq $Distro) {
        $base = $k.BasePath -replace '^\\\\\?\\', ''
        $cand = Join-Path $base "ext4.vhdx"
        if (Test-Path $cand) { $script:wslVhdx = $cand }
    }
}
$dockerVhdx = Join-Path $env:LOCALAPPDATA "Docker\wsl\disk\docker_data.vhdx"
if (-not (Test-Path $dockerVhdx)) { $dockerVhdx = $null }

$before = Free-GB
Say "C: free before: $before GB"
foreach ($f in @($wslVhdx, $dockerVhdx)) {
    if ($f) { "{0}  {1:N1} GB" -f $f, ((Get-Item $f).Length / 1GB) | Write-Host }
}
if (-not $wslVhdx) { Warn "Could not find the '$Distro' disk file. Check the distro name with: wsl -l -v"; if (-not $DryRun) { exit 1 } }

if (-not $DryRun -and -not $Yes) {
    Warn "`nThis will end all WSL sessions and stop Docker Desktop."
    if ($DockerPrune) { Warn "It will also DELETE ALL Docker images, containers, volumes and build cache." }
    if ((Read-Host "Type YES to continue") -ne "YES") { Write-Host "Cancelled."; exit 0 }
}

# ---- 1. Docker clean-up (needs a working Docker engine) --------------------
if ($DockerPrune) {
    Run "Pruning Docker (all images, containers, volumes, build cache)..." {
        $docker = Get-Command docker -ErrorAction SilentlyContinue
        if (-not $docker) { $docker = "C:\Program Files\Docker\Docker\resources\bin\docker.exe" } else { $docker = $docker.Source }
        $job = Start-Job { param($d) & $d system prune -a --volumes -f 2>&1 } -ArgumentList $docker
        if (Wait-Job $job -Timeout 180) { Receive-Job $job | Write-Host }
        else {
            Stop-Job $job
            Warn "Docker engine did not answer in 3 minutes (often a full C: drive). Skipping the prune."
            Warn "Fallback: Docker Desktop -> Settings -> Troubleshoot -> Clean / Purge data."
        }
        Remove-Job $job -Force
    }
}

# ---- 2. clean caches and trim inside WSL -----------------------------------
Run "Cleaning caches inside WSL and trimming the disk..." {
    wsl -d $Distro -u root -- bash -lc 'rm -rf /root/.cache 2>/dev/null; for h in /home/*; do rm -rf "$h/.cache/uv" "$h/.cache/pip" 2>/dev/null; done; apt-get clean 2>/dev/null; fstrim -av 2>&1'
}

# ---- 3. shut everything down ----------------------------------------------
Run "Stopping Docker Desktop and WSL..." {
    Get-Process "Docker Desktop", "com.docker.backend", "com.docker.proxy" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    wsl --shutdown
    Start-Sleep -Seconds 8
}

# ---- 4. compact the disk files ---------------------------------------------
function Compact-Vhdx($path) {
    if (-not $path) { return }
    $sizeBefore = (Get-Item $path).Length / 1GB
    $script = Join-Path $env:TEMP "compact_vhdx.txt"
    @("select vdisk file=`"$path`"", "attach vdisk readonly", "compact vdisk", "detach vdisk", "exit") | Set-Content -Path $script -Encoding ASCII
    diskpart /s $script | Out-Null
    $sizeAfter = (Get-Item $path).Length / 1GB
    "{0}: {1:N1} GB -> {2:N1} GB" -f (Split-Path $path -Leaf), $sizeBefore, $sizeAfter | Write-Host
    Remove-Item $script -Force -ErrorAction SilentlyContinue
}
Run "Compacting the WSL disk (this can take several minutes)..." { Compact-Vhdx $wslVhdx }
if ($dockerVhdx) { Run "Compacting the Docker disk..." { Compact-Vhdx $dockerVhdx } }

# ---- 5. sparse mode so it shrinks by itself next time ----------------------
Run "Enabling sparse mode for '$Distro'..." {
    wsl --manage $Distro --set-sparse true 2>&1 | Write-Host
    wsl --shutdown
}

$after = Free-GB
Say "`nC: free after: $after GB  (was $before GB, gained $([math]::Round($after - $before, 2)) GB)"
if (-not $DryRun) { Write-Host "Start Docker Desktop again if you need it. Open a new WSL terminal to continue working." }
