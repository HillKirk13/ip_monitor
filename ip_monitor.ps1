param(
    [int]$DurationSeconds = 180,
    [int]$IntervalMs = 500,
    [string]$TargetsFile = "",
    [string]$OutputDir = ""
)

# 兼容 Windows 7 (PowerShell 2.0) 及 Win10 / Win11
$ErrorActionPreference = "Continue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
if ([string]::IsNullOrEmpty($TargetsFile)) {
    $TargetsFile = Join-Path $ScriptDir "targets.txt"
}
if ([string]::IsNullOrEmpty($OutputDir)) {
    $desktop = [Environment]::GetFolderPath("Desktop")
    if (-not [string]::IsNullOrEmpty($desktop) -and (Test-Path $desktop)) {
        $OutputDir = $desktop
    } else {
        $OutputDir = $ScriptDir
    }
}
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

# 检查管理员权限
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Clear-Host
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "           终端异常外联与木马快速排查工具 (Windows)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
if (-not $isAdmin) {
    Write-Host "[警告] 当前未以管理员权限运行，部分系统高权限进程信息可能无法读取。" -ForegroundColor Yellow
    Write-Host "       建议关闭后右键 '点我开始排查_Windows.bat' -> 以管理员身份运行。" -ForegroundColor Yellow
    Write-Host ""
}

# 1. 读取监控目标
$rawTargets = @()
if (Test-Path $TargetsFile) {
    $lines = Get-Content -Path $TargetsFile -Encoding UTF8 -ErrorAction SilentlyContinue
    foreach ($line in $lines) {
        $clean = ($line -replace '#.*$', '').Trim()
        if (-not [string]::IsNullOrEmpty($clean)) {
            $rawTargets += $clean
        }
    }
}

if ($rawTargets.Count -eq 0) {
    Write-Host "未在 targets.txt 中检测到预设排查目标。" -ForegroundColor Yellow
    $userInput = Read-Host "请输入要排查的异常IP、网段前缀或域名（多个可用逗号或空格分隔）"
    if (-not [string]::IsNullOrEmpty($userInput)) {
        $parts = $userInput -split '[,\s;]+'
        foreach ($p in $parts) {
            $t = $p.Trim()
            if (-not [string]::IsNullOrEmpty($t)) {
                $rawTargets += $t
            }
        }
    }
}

if ($rawTargets.Count -eq 0) {
    Write-Host "[错误] 未提供任何排查目标，程序退出。" -ForegroundColor Red
    exit 1
}

# 解析域名目标为 IP，同时保留原始字符串用于 DNS 缓存匹配
$allTargetStrings = @()
$matchIPs = @()
foreach ($t in $rawTargets) {
    if ($allTargetStrings -notcontains $t) {
        $allTargetStrings += $t
    }
    if ($t -match '[a-zA-Z]') {
        try {
            $addrs = [System.Net.Dns]::GetHostAddresses($t)
            foreach ($addr in $addrs) {
                $ipStr = $addr.IPAddressToString
                if ($matchIPs -notcontains $ipStr) {
                    $matchIPs += $ipStr
                }
            }
        } catch {
            # 域名当前无法解析不影响继续排查 DNS 缓存和后续状态
        }
    } else {
        if ($matchIPs -notcontains $t) {
            $matchIPs += $t
        }
    }
}

# 2. 采集本机基础信息
$osInfo = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction SilentlyContinue
$osCaption = if ($osInfo) { "$($osInfo.Caption) ($($osInfo.Version))" } else { "Unknown Windows" }
$netConfigs = @(Get-WmiObject -Class Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPEnabled -eq $true })
$netSummary = @()
$primaryIP = "0.0.0.0"
foreach ($nc in $netConfigs) {
    $ips = @()
    if ($nc.IPAddress) {
        foreach ($ip in $nc.IPAddress) {
            if ($ip -match '^\d+\.\d+\.\d+\.\d+$') {
                $ips += $ip
                if ($primaryIP -eq "0.0.0.0" -and $ip -ne "127.0.0.1") {
                    $primaryIP = $ip
                }
            }
        }
    }
    if ($ips.Count -gt 0) {
        $netSummary += ("{0} | IP: {1} | MAC: {2}" -f $nc.Description, ($ips -join ","), $nc.MACAddress)
    }
}

$safeHost = ($env:COMPUTERNAME -replace '[^a-zA-Z0-9_\-]', '_')
$safeIP = ($primaryIP -replace '[^0-9\.]', '_')
$timestampTag = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportFile = Join-Path $OutputDir ("排查报告_{0}_{1}_{2}.txt" -f $safeHost, $safeIP, $timestampTag)

function Write-Report {
    param([string]$Text)
    $Text | Out-File -FilePath $ReportFile -Append -Encoding UTF8
}

function Format-SafeDate {
    param($DateVal)
    if ($null -eq $DateVal) { return "N/A" }
    try {
        return ([DateTime]$DateVal).ToString("yyyy-MM-dd HH:mm:ss")
    } catch {
        return "N/A"
    }
}

function Convert-WmiDate {
    param([string]$WmiDate)
    if ([string]::IsNullOrEmpty($WmiDate)) { return "N/A" }
    try {
        return [System.Management.ManagementDateTimeConverter]::ToDateTime($WmiDate).ToString("yyyy-MM-dd HH:mm:ss")
    } catch {
        return "N/A"
    }
}

function Resolve-CommandFilePath {
    param([string]$CommandLine)
    if ([string]::IsNullOrEmpty($CommandLine)) { return "" }
    $expanded = [System.Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    $expanded = $expanded -replace '(?<!^)[\\]{2,}', '\'

    if ($expanded.StartsWith('"')) {
        $endQuote = $expanded.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $cand = $expanded.Substring(1, $endQuote - 1).Trim()
            if (Test-Path -LiteralPath $cand -PathType Leaf -ErrorAction SilentlyContinue) {
                return $cand
            }
            return ""
        }
    }

    if (Test-Path -LiteralPath $expanded -PathType Leaf -ErrorAction SilentlyContinue) {
        return $expanded
    }

    if ($expanded -match '^(?i)([a-zA-Z]:\\.+?\.(?:exe|dll|bat|cmd|vbs|ps1|scr|msi|com))(?:\s|$)') {
        $cand = $matches[1].Trim()
        if (Test-Path -LiteralPath $cand -PathType Leaf -ErrorAction SilentlyContinue) {
            return $cand
        }
    }

    $parts = $expanded -split '\s+'
    $acc = ""
    foreach ($p in $parts) {
        $acc = if ($acc -eq "") { $p } else { "$acc $p" }
        $clean = $acc.Trim('"')
        if (Test-Path -LiteralPath $clean -PathType Leaf -ErrorAction SilentlyContinue) {
            return $clean
        }
    }
    return ""
}

function Get-SignatureShort {
    param([string]$FilePath)
    if ([string]::IsNullOrEmpty($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf -ErrorAction SilentlyContinue)) {
        return "N/A"
    }
    try {
        $sig = $null
        if ($PSVersionTable.PSVersion.Major -ge 3) {
            $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction SilentlyContinue
        } else {
            $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction SilentlyContinue
        }
        if ($null -eq $sig) { return "Unknown" }
        if ($sig.SignerCertificate) {
            $subj = [string]$sig.SignerCertificate.Subject
            if ($subj -match 'CN=([^,]+)') {
                $subj = $matches[1].Trim('"')
            }
            return ("{0} ({1})" -f $sig.Status, $subj)
        }
        return [string]$sig.Status
    } catch {
        return "检查失败"
    }
}

function Get-ZoneIdentifierInfo {
    param([string]$FilePath)
    if ([string]::IsNullOrEmpty($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf -ErrorAction SilentlyContinue)) {
        return ""
    }
    $lines = $null
    try {
        if ($PSVersionTable.PSVersion.Major -ge 3) {
            $lines = Get-Content -LiteralPath $FilePath -Stream Zone.Identifier -ErrorAction SilentlyContinue
        } else {
            if ($FilePath -notmatch '["&|<>%]') {
                $lines = cmd /c "more < `"$FilePath`:Zone.Identifier`" 2>nul"
            }
        }
    } catch {
        return ""
    }
    if (-not $lines) { return "" }

    $zoneId = ""
    $hostUrl = ""
    $refUrl = ""
    foreach ($l in $lines) {
        $s = ([string]$l).Trim()
        if ($s -match '^ZoneId=(.+)$') { $zoneId = $matches[1].Trim() }
        elseif ($s -match '^HostUrl=(.+)$') {
            $hostUrl = $matches[1].Trim()
            if ($hostUrl.Length -gt 160) { $hostUrl = $hostUrl.Substring(0, 160) + "..." }
        } elseif ($s -match '^ReferrerUrl=(.+)$') {
            $refUrl = $matches[1].Trim()
            if ($refUrl.Length -gt 160) { $refUrl = $refUrl.Substring(0, 160) + "..." }
        }
    }
    $parts = @()
    if ($zoneId) { $parts += "ZoneId=$zoneId" }
    if ($hostUrl) { $parts += "HostUrl=$hostUrl" }
    if ($refUrl) { $parts += "ReferrerUrl=$refUrl" }
    return ($parts -join "; ")
}

function Get-RecentFilesFast {
    param(
        [string]$RootDir,
        [DateTime]$CutoffStart,
        [DateTime]$CutoffEnd,
        [string[]]$Extensions,
        [int]$MaxDepth = 5,
        [int]$MaxPerDir = 5,
        [int]$MaxTotal = 200,
        [bool]$ExcludeDllNoise = $false
    )
    $results = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrEmpty($RootDir) -or -not (Test-Path -LiteralPath $RootDir -PathType Container -ErrorAction SilentlyContinue)) {
        return @()
    }

    $skipDirs = @("cache", "code cache", "gpucache", "dawncache", "grshadercache", "shadercache", "crashpad", "node_modules", ".git", "service worker", "squirreltemp")
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($RootDir, 0))

    while ($queue.Count -gt 0 -and $results.Count -lt $MaxTotal) {
        $item = $queue.Dequeue()
        $currDir = [string]$item[0]
        $depth = [int]$item[1]

        $dirMatches = New-Object System.Collections.ArrayList
        try {
            $files = [System.IO.Directory]::GetFiles($currDir)
            foreach ($fp in $files) {
                $ext = [System.IO.Path]::GetExtension($fp).ToLower()
                if ($Extensions -and $Extensions.Count -gt 0 -and ($Extensions -notcontains $ext)) { continue }
                if ($ExcludeDllNoise -and $ext -eq ".dll") {
                    $fn = [System.IO.Path]::GetFileName($fp).ToLower()
                    if ($fn -match '^(api-ms-win-|ext-ms-win-|ucrtbase\.dll|vcruntime|msvcp)') { continue }
                }
                try {
                    $fi = New-Object System.IO.FileInfo($fp)
                    $ct = $fi.CreationTime
                    $wt = $fi.LastWriteTime
                    if (($ct -ge $CutoffStart -and $ct -le $CutoffEnd) -or ($wt -ge $CutoffStart -and $wt -le $CutoffEnd)) {
                        [void]$dirMatches.Add($fi)
                    }
                } catch {}
            }
        } catch {}

        if ($dirMatches.Count -gt 0) {
            $picked = @($dirMatches | Sort-Object { if ($_.CreationTime -gt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime } } -Descending | Select-Object -First $MaxPerDir)
            foreach ($pf in $picked) {
                [void]$results.Add($pf)
                if ($results.Count -ge $MaxTotal) { break }
            }
        }

        if ($depth -lt $MaxDepth -and $results.Count -lt $MaxTotal) {
            try {
                $subDirs = [System.IO.Directory]::GetDirectories($currDir)
                foreach ($sd in $subDirs) {
                    $sdName = [System.IO.Path]::GetFileName($sd).ToLower()
                    if ($skipDirs -contains $sdName) { continue }
                    try {
                        $di = New-Object System.IO.DirectoryInfo($sd)
                        if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    } catch { continue }
                    $queue.Enqueue(@($sd, ($depth + 1)))
                }
            } catch {}
        }
    }
    return @($results.ToArray())
}

function Get-ProcessAncestry {
    param([int]$StartPid)
    $chain = @()
    $visited = @{}
    $curr = $StartPid
    for ($depth = 0; $depth -lt 8; $depth++) {
        if ($curr -le 0 -or $visited.ContainsKey([string]$curr)) { break }
        $visited[[string]$curr] = $true
        $p = Get-WmiObject -Class Win32_Process -Filter ("ProcessId={0}" -f $curr) -ErrorAction SilentlyContinue
        if (-not $p) { break }
        if ($depth -gt 0) {
            $chain += ("PID={0} | {1} | 启动:{2} | 路径:{3} | 参数:{4}" -f `
                $p.ProcessId, $p.Name, (Convert-WmiDate $p.CreationDate), $p.ExecutablePath, $p.CommandLine)
        }
        $nextPid = 0
        if ($p.ParentProcessId) { $nextPid = [int]$p.ParentProcessId }
        $curr = $nextPid
    }
    return $chain
}

function Resolve-LnkTarget {
    param(
        [string]$LnkPath,
        $WshShell = $null
    )
    try {
        if ($null -eq $WshShell) {
            $WshShell = New-Object -ComObject WScript.Shell
        }
        $sc = $WshShell.CreateShortcut($LnkPath)
        $target = [string]$sc.TargetPath
        $args = [string]$sc.Arguments
        return ("$target $args").Trim()
    } catch {
        return ""
    }
}

function Get-FileSha256 {
    param([string]$FilePath)
    if ([string]::IsNullOrEmpty($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf -ErrorAction SilentlyContinue)) {
        return "N/A"
    }
    $stream = $null
    $sha = $null
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $stream = [System.IO.File]::OpenRead($FilePath)
        $hashBytes = $sha.ComputeHash($stream)
        $sb = New-Object System.Text.StringBuilder
        foreach ($b in $hashBytes) {
            [void]$sb.Append($b.ToString("x2"))
        }
        return $sb.ToString()
    } catch {
        return "读取失败($($_.Exception.Message))"
    } finally {
        if ($stream) { $stream.Dispose() }
        if ($sha) { $sha.Clear() }
    }
}

function Test-LiteralMatch {
    param(
        [string]$Haystack,
        [string[]]$Needles
    )
    if ([string]::IsNullOrEmpty($Haystack)) { return $null }
    foreach ($n in $Needles) {
        if (-not [string]::IsNullOrEmpty($n)) {
            if ($Haystack.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                return $n
            }
        }
    }
    return $null
}

function Get-DnsAndArpSnapshot {
    param([string]$StageName)
    Write-Report ""
    Write-Report "=== DNS 缓存与 ARP 表快照 ($StageName - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ==="

    $dnsOut = cmd /c "ipconfig /displaydns 2>nul"
    $dnsHits = @()
    if ($dnsOut) {
        for ($i = 0; $i -lt $dnsOut.Count; $i++) {
            $line = [string]$dnsOut[$i]
            $matched = Test-LiteralMatch -Haystack $line -Needles $allTargetStrings
            if ($null -eq $matched -and $matchIPs.Count -gt 0) {
                $matched = Test-LiteralMatch -Haystack $line -Needles $matchIPs
            }
            if ($null -ne $matched) {
                $startIdx = [Math]::Max(0, $i - 2)
                $endIdx = [Math]::Min($dnsOut.Count - 1, $i + 5)
                $dnsHits += "--- 命中目标 [$matched] ---"
                for ($j = $startIdx; $j -le $endIdx; $j++) {
                    $dnsHits += [string]$dnsOut[$j]
                }
            }
        }
    }
    if ($dnsHits.Count -gt 0) {
        Write-Report "[!] DNS 缓存中发现疑似目标记录："
        foreach ($dh in $dnsHits) { Write-Report ("    " + $dh) }
    } else {
        Write-Report "DNS 缓存中未发现目标匹配项。"
    }

    $arpOut = cmd /c "arp -a 2>nul"
    if ($arpOut) {
        $arpHits = @()
        foreach ($al in $arpOut) {
            $m = Test-LiteralMatch -Haystack ([string]$al) -Needles $matchIPs
            if ($null -ne $m) {
                $arpHits += [string]$al
            }
        }
        if ($arpHits.Count -gt 0) {
            Write-Report "[!] ARP 表中发现匹配条目："
            foreach ($ah in $arpHits) { Write-Report ("    " + $ah) }
        }
    }
    return $dnsHits.Count
}

# 写入报告头
Write-Report "============================================================"
Write-Report "终端异常外联与木马快速排查报告"
Write-Report "============================================================"
Write-Report ("排查时间   : {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Write-Report ("计算机名   : {0}" -f $env:COMPUTERNAME)
Write-Report ("当前用户   : {0}\{1} (管理员权限: {2})" -f $env:USERDOMAIN, $env:USERNAME, $isAdmin)
Write-Report ("操作系统   : {0}" -f $osCaption)
Write-Report ("监控目标   : {0}" -f ($allTargetStrings -join ", "))
if ($matchIPs.Count -gt 0) {
    Write-Report ("IP匹配列表 : {0}" -f ($matchIPs -join ", "))
}
Write-Report "网卡信息   :"
foreach ($ns in $netSummary) {
    Write-Report ("  - {0}" -f $ns)
}

Write-Host ("本机信息: {0} ({1}) | 管理员: {2}" -f $env:COMPUTERNAME, $primaryIP, $isAdmin)
Write-Host ("监控目标: {0}" -f ($allTargetStrings -join ", "))
Write-Host ("报告文件: {0}" -f $ReportFile)
Write-Host ""
Write-Host "[1/3] 正在采集静态启动项、可疑服务与最近文件快照..." -ForegroundColor Cyan

# 3. 静态持久化快筛
Write-Report ""
Write-Report "=== 静态持久化与近期文件快筛 ==="

Write-Report ""
Write-Report "--- [1] 开机自启动项 (Win32_StartupCommand) ---"
$startups = @(Get-WmiObject -Class Win32_StartupCommand -ErrorAction SilentlyContinue)
if ($startups.Count -eq 0) {
    Write-Report "  (无或无权读取)"
} else {
    foreach ($s in $startups) {
        $extra = ""
        $targetFile = Resolve-CommandFilePath -CommandLine ([string]$s.Command)
        if (-not [string]::IsNullOrEmpty($targetFile)) {
            try {
                $fi = New-Object System.IO.FileInfo($targetFile)
                $sigShort = Get-SignatureShort -FilePath $targetFile
                $motw = Get-ZoneIdentifierInfo -FilePath $targetFile
                $extra = " | 创建:{0} | 修改:{1} | 签名:{2}" -f (Format-SafeDate $fi.CreationTime), (Format-SafeDate $fi.LastWriteTime), $sigShort
                if ($motw) { $extra += " | MotW:{0}" -f $motw }
            } catch {}
        }
        Write-Report ("  名称: {0} | 用户: {1} | 命令: {2} | 位置: {3}{4}" -f $s.Name, $s.User, $s.Command, $s.Location, $extra)
    }
}

Write-Report ""
Write-Report "--- [2] 非 svchost 运行中服务 (Win32_Service) ---"
$services = @(Get-WmiObject -Class Win32_Service -ErrorAction SilentlyContinue | Where-Object {
    $_.State -eq "Running" -and $_.PathName -and ($_.PathName -notmatch 'C:\\Windows\\system32\\svchost\.exe')
})
if ($services.Count -eq 0) {
    Write-Report "  (无)"
} else {
    foreach ($svc in $services) {
        $svcExtra = ""
        $svcFile = Resolve-CommandFilePath -CommandLine ([string]$svc.PathName)
        if (-not [string]::IsNullOrEmpty($svcFile)) {
            try {
                $sfi = New-Object System.IO.FileInfo($svcFile)
                $sSig = Get-SignatureShort -FilePath $svcFile
                $svcExtra = " | 创建:{0} | 签名:{1}" -f (Format-SafeDate $sfi.CreationTime), $sSig
            } catch {}
        }
        Write-Report ("  服务: {0} ({1}) | 启动: {2} | 路径: {3}{4}" -f $svc.Name, $svc.DisplayName, $svc.StartMode, $svc.PathName, $svcExtra)
    }
}

Write-Report ""
Write-Report "--- [3] 非微软计划任务 ---"
$schCount = 0
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
        foreach ($tk in $tasks) {
            $tInfo = Get-ScheduledTaskInfo -TaskName $tk.TaskName -TaskPath $tk.TaskPath -ErrorAction SilentlyContinue
            $lastRun = if ($tInfo) { Format-SafeDate $tInfo.LastRunTime } else { "N/A" }
            $actItems = @()
            $actCreate = ""
            if ($tk.Actions) {
                foreach ($act in $tk.Actions) {
                    if ($act.Execute) {
                        $cmdStr = ("{0} {1}" -f $act.Execute, $act.Arguments).Trim()
                        $actItems += $cmdStr
                        if (-not $actCreate) {
                            $af = Resolve-CommandFilePath -CommandLine $cmdStr
                            if ($af) {
                                try {
                                    $afi = New-Object System.IO.FileInfo($af)
                                    $actCreate = Format-SafeDate $afi.CreationTime
                                } catch {}
                            }
                        }
                    } elseif ($act.ClassId) {
                        $actItems += ("COM:{0}" -f $act.ClassId)
                    }
                }
            }
            $actText = if ($actItems.Count -gt 0) { $actItems -join "; " } else { "N/A" }
            $createTag = if ($actCreate) { " | 目标创建: $actCreate" } else { "" }
            Write-Report ("  任务: {0}{1} | 状态: {2} | 作者: {3} | 上次运行: {4} | 动作: {5}{6}" -f `
                $tk.TaskPath, $tk.TaskName, $tk.State, $tk.Author, $lastRun, $actText, $createTag)
            $schCount++
            if ($schCount -ge 60) {
                Write-Report "  ... (仅保留前 60 条非微软计划任务)"
                break
            }
        }
    } catch {}
} else {
    $schOut = cmd /c "schtasks /query /fo CSV /v 2>nul"
    $headerLine = $null
    if ($schOut) {
        foreach ($line in $schOut) {
            $str = ([string]$line).Trim()
            if ([string]::IsNullOrEmpty($str)) { continue }
            if ($null -eq $headerLine) {
                $headerLine = $str
                continue
            }
            if ($str -eq $headerLine -or $str -match '^"(HostName|主机名)"') { continue }
            if ($str.IndexOf("\Microsoft\", [StringComparison]::OrdinalIgnoreCase) -ge 0) { continue }
            try {
                $row = @($headerLine, $str | ConvertFrom-Csv)[0]
                $tName = if ($row.'任务名') { $row.'任务名' } else { $row.TaskName }
                $tState = if ($row.'计划任务状态') { $row.'计划任务状态' } else { $row.'Scheduled Task State' }
                $tLast = if ($row.'上次运行时间') { $row.'上次运行时间' } else { $row.'Last Run Time' }
                $tAuthor = if ($row.'创建者') { $row.'创建者' } else { $row.Author }
                $tCmd = if ($row.'要运行的任务') { $row.'要运行的任务' } else { $row.'Task To Run' }
                if ($tName) {
                    Write-Report ("  任务: {0} | 状态: {1} | 作者: {2} | 上次运行: {3} | 动作: {4}" -f $tName, $tState, $tAuthor, $tLast, $tCmd)
                } else {
                    Write-Report ("  " + $str)
                }
            } catch {
                Write-Report ("  " + $str)
            }
            $schCount++
            if ($schCount -ge 60) {
                Write-Report "  ... (仅保留前 60 条非微软计划任务)"
                break
            }
        }
    }
}
if ($schCount -eq 0) {
    Write-Report "  (未发现非微软计划任务或无权读取)"
}

Write-Report ""
Write-Report "--- [4] 近 7 天高危目录新增/修改可执行文件 (主程序最多40条 + DLL最多20条) ---"
$nowDt = Get-Date
$cutoff = $nowDt.AddDays(-7)
$mainExts = @(".exe", ".bat", ".vbs", ".ps1", ".scr", ".msi", ".cmd", ".lnk")
$watchExts = $mainExts + @(".dll")
$watchDirs = @(
    $env:TEMP,
    (Join-Path $env:USERPROFILE "Downloads"),
    (Join-Path $env:USERPROFILE "Desktop"),
    $env:APPDATA,
    $env:LOCALAPPDATA
)
$candidateMap = @{}
foreach ($dir in $watchDirs) {
    if ([string]::IsNullOrEmpty($dir)) { continue }
    $found = @(Get-RecentFilesFast -RootDir $dir -CutoffStart $cutoff -CutoffEnd $nowDt -Extensions $watchExts -MaxDepth 5 -MaxPerDir 5 -MaxTotal 200 -ExcludeDllNoise $true)
    foreach ($f in $found) {
        if (-not $candidateMap.ContainsKey($f.FullName)) {
            $candidateMap[$f.FullName] = $f
        }
    }
}
$sortedCandidates = @($candidateMap.Values | Sort-Object { if ($_.CreationTime -gt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime } } -Descending)
$mainList = @($sortedCandidates | Where-Object { $mainExts -contains $_.Extension.ToLower() } | Select-Object -First 40)
$dllList = @($sortedCandidates | Where-Object { $_.Extension.ToLower() -eq ".dll" } | Select-Object -First 20)
$recentFiles = @($mainList + $dllList | Sort-Object { if ($_.CreationTime -gt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime } } -Descending)

if ($recentFiles.Count -eq 0) {
    Write-Report "  (近 7 天未发现新增或修改的可执行文件)"
} else {
    foreach ($rf in $recentFiles) {
        $motwTag = ""
        if ($mainExts -contains $rf.Extension.ToLower()) {
            $motw = Get-ZoneIdentifierInfo -FilePath $rf.FullName
            if ($motw) { $motwTag = " | MotW:" + $motw }
        }
        Write-Report ("  创建:{0} | 修改:{1} | {2} bytes | {3}{4}" -f `
            (Format-SafeDate $rf.CreationTime), (Format-SafeDate $rf.LastWriteTime), $rf.Length, $rf.FullName, $motwTag)
    }
}

$dnsStartHits = Get-DnsAndArpSnapshot -StageName "开始时"

# 4. 实时网络外联轮询 (TCP + UDP)
Write-Host ""
if ($DurationSeconds -gt 0) {
    Write-Host ("[2/3] 正在持续监控 TCP/UDP 外联，预计耗时 {0} 秒（按 Ctrl+C 可提前结束）..." -f $DurationSeconds) -ForegroundColor Cyan
} else {
    Write-Host "[2/3] 正在持续监控 TCP/UDP 外联（按 Ctrl+C 停止）..." -ForegroundColor Cyan
}

Write-Report ""
Write-Report "=== 实时外联监控记录 (TCP/UDP, 轮询间隔 ${IntervalMs}ms) ==="

$seenHits = @{}
$forensicPids = @{}
$hitAnchors = @()
$totalAlertEvents = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$lastProgressSec = -10

try {
    while ($DurationSeconds -eq 0 -or $sw.Elapsed.TotalSeconds -lt $DurationSeconds) {
        $elapsedSec = [int]$sw.Elapsed.TotalSeconds
        if ($DurationSeconds -gt 0 -and ($elapsedSec - $lastProgressSec) -ge 10) {
            $remain = [Math]::Max(0, $DurationSeconds - $elapsedSec)
            Write-Host ("  ... 监控进行中：已用 {0}s，剩余约 {1}s，累计命中连接类型 {2} 条" -f $elapsedSec, $remain, $seenHits.Count) -ForegroundColor DarkGray
            $lastProgressSec = $elapsedSec
        }

        $netstatLines = cmd /c "netstat -ano 2>nul"
        if ($netstatLines) {
            foreach ($rawLine in $netstatLines) {
                $trimmed = ([string]$rawLine).Trim()
                if ($trimmed -notmatch '^(TCP|UDP)\s+') { continue }

                $tokens = $trimmed -split '\s+'
                $proto = $tokens[0]
                $localAddr = ""
                $foreignAddr = ""
                $state = "N/A"
                $pidStr = ""

                if ($proto -eq "TCP" -and $tokens.Count -ge 5) {
                    $localAddr = $tokens[1]
                    $foreignAddr = $tokens[2]
                    $state = $tokens[3]
                    $pidStr = $tokens[4]
                } elseif ($proto -eq "UDP" -and $tokens.Count -ge 4) {
                    $localAddr = $tokens[1]
                    $foreignAddr = $tokens[2]
                    $state = "UDP"
                    $pidStr = $tokens[3]
                } else {
                    continue
                }

                $matchedTarget = Test-LiteralMatch -Haystack $foreignAddr -Needles $matchIPs
                if ($null -eq $matchedTarget) { continue }

                $nowStr = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                $hitKey = "{0}|{1}|{2}|{3}|{4}" -f $proto, $localAddr, $foreignAddr, $state, $pidStr

                if (-not $seenHits.ContainsKey($hitKey)) {
                    $seenHits[$hitKey] = @{
                        Proto = $proto
                        Local = $localAddr
                        Foreign = $foreignAddr
                        State = $state
                        Pid = $pidStr
                        Matched = $matchedTarget
                        FirstSeen = $nowStr
                        LastSeen = $nowStr
                        Count = 1
                    }
                    $totalAlertEvents++

                    $alertMsg = "[{0}] [命中:{1}] {2} {3} -> {4} ({5}) PID={6}" -f $nowStr, $matchedTarget, $proto, $localAddr, $foreignAddr, $state, $pidStr
                    Write-Host $alertMsg -ForegroundColor Red
                    Write-Report $alertMsg

                    # 对首次命中的 PID 立即取证
                    if (-not $forensicPids.ContainsKey($pidStr)) {
                        $forensicPids[$pidStr] = $true
                        $procInfo = $null
                        if ($pidStr -match '^\d+$') {
                            $procInfo = Get-WmiObject -Class Win32_Process -Filter ("ProcessId={0}" -f $pidStr) -ErrorAction SilentlyContinue
                        }
                        Write-Report ("  --- PID={0} 进程取证详情 ---" -f $pidStr)
                        if ($procInfo) {
                            $exePath = $procInfo.ExecutablePath
                            $cmdLine = $procInfo.CommandLine
                            $ppid = $procInfo.ParentProcessId
                            $procStartStr = Convert-WmiDate $procInfo.CreationDate
                            $parentName = "N/A"
                            $parentPath = "N/A"
                            if ($ppid) {
                                $pProc = Get-WmiObject -Class Win32_Process -Filter ("ProcessId={0}" -f $ppid) -ErrorAction SilentlyContinue
                                if ($pProc) {
                                    $parentName = $pProc.Name
                                    $parentPath = $pProc.ExecutablePath
                                }
                            }

                            $sigStatus = "N/A"
                            $sha256 = "N/A"
                            $exeCreateDt = $null
                            $exeWriteDt = $null
                            $exeAccessDt = $null
                            $exeSize = "N/A"
                            $exeDir = ""
                            $dirCreateDt = $null
                            $motwInfo = ""
                            $anchorDt = $null

                            if (-not [string]::IsNullOrEmpty($exePath) -and (Test-Path -LiteralPath $exePath -PathType Leaf -ErrorAction SilentlyContinue)) {
                                if ($PSVersionTable.PSVersion.Major -ge 3) {
                                    $sig = Get-AuthenticodeSignature -LiteralPath $exePath -ErrorAction SilentlyContinue
                                } else {
                                    $sig = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction SilentlyContinue
                                }
                                if ($sig) {
                                    $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "无" }
                                    $sigStatus = "{0} (签发者: {1})" -f $sig.Status, $signer
                                }
                                $sha256 = Get-FileSha256 -FilePath $exePath
                                try {
                                    $efi = New-Object System.IO.FileInfo($exePath)
                                    $exeCreateDt = $efi.CreationTime
                                    $exeWriteDt = $efi.LastWriteTime
                                    $exeAccessDt = $efi.LastAccessTime
                                    $exeSize = "$($efi.Length) bytes"
                                    $exeDir = $efi.DirectoryName
                                    $anchorDt = $exeCreateDt
                                    if ($exeDir -and (Test-Path -LiteralPath $exeDir -PathType Container -ErrorAction SilentlyContinue)) {
                                        $edi = New-Object System.IO.DirectoryInfo($exeDir)
                                        $dirCreateDt = $edi.CreationTime
                                        if ($null -eq $anchorDt -or $dirCreateDt -lt $anchorDt) {
                                            $anchorDt = $dirCreateDt
                                        }
                                    }
                                } catch {}
                                $motwInfo = Get-ZoneIdentifierInfo -FilePath $exePath
                            }

                            $fLines = @(
                                ("  进程名称     : {0} (启动时间: {1})" -f $procInfo.Name, $procStartStr),
                                ("  文件位置     : {0} (大小: {1})" -f $exePath, $exeSize),
                                ("  文件时间戳   : 创建={0} | 修改={1} | 访问={2}" -f (Format-SafeDate $exeCreateDt), (Format-SafeDate $exeWriteDt), (Format-SafeDate $exeAccessDt)),
                                ("  所在目录创建 : {0} ({1})" -f (Format-SafeDate $dirCreateDt), $exeDir),
                                ("  下载来源MotW : {0}" -f $(if ($motwInfo) { $motwInfo } else { "(无 Zone.Identifier 记录)" })),
                                ("  启动参数     : {0}" -f $cmdLine),
                                ("  直接父进程   : {0} (PID={1}, 路径={2})" -f $parentName, $ppid, $parentPath),
                                ("  数字签名     : {0}" -f $sigStatus),
                                ("  SHA256       : {0}" -f $sha256)
                            )
                            foreach ($fl in $fLines) {
                                Write-Host $fl -ForegroundColor Yellow
                                Write-Report $fl
                            }

                            # 完整祖先进程链
                            if ($pidStr -match '^\d+$') {
                                $ancestry = @(Get-ProcessAncestry -StartPid ([int]$pidStr))
                                if ($ancestry.Count -gt 0) {
                                    Write-Report "  --- 祖先进程链 (自近及远) ---"
                                    foreach ($anc in $ancestry) {
                                        Write-Report ("    <- " + $anc)
                                    }
                                }
                            }

                            # 已加载非系统/同目录 DLL 模块
                            if ($pidStr -match '^\d+$') {
                                Write-Report "  --- 已加载非系统/同目录模块 (最多25条) ---"
                                try {
                                    $gp = Get-Process -Id ([int]$pidStr) -ErrorAction Stop
                                    $mods = @($gp.Modules | Where-Object {
                                        $mp = [string]$_.FileName
                                        (-not [string]::IsNullOrEmpty($mp)) -and (
                                            (-not [string]::IsNullOrEmpty($exeDir) -and $mp.StartsWith($exeDir, [StringComparison]::OrdinalIgnoreCase)) -or
                                            ($mp -notmatch '^(?i)C:\\Windows\\')
                                        )
                                    } | Select-Object -First 25)
                                    if ($mods.Count -eq 0) {
                                        Write-Report "    (未发现非 C:\Windows 模块)"
                                    } else {
                                        foreach ($m in $mods) {
                                            $mPath = [string]$m.FileName
                                            $mCreated = "N/A"
                                            $mCreatedDt = $null
                                            try {
                                                $mfi = New-Object System.IO.FileInfo($mPath)
                                                $mCreatedDt = $mfi.CreationTime
                                                $mCreated = Format-SafeDate $mCreatedDt
                                            } catch {}
                                            $mSig = Get-SignatureShort -FilePath $mPath
                                            Write-Report ("    {0} | 创建:{1} | 签名:{2}" -f $mPath, $mCreated, $mSig)
                                            if ($null -ne $mCreatedDt -and $mSig -notmatch '^Valid \(.*Microsoft') {
                                                if ($null -eq $anchorDt -or $mCreatedDt -lt $anchorDt) {
                                                    $anchorDt = $mCreatedDt
                                                }
                                            }
                                        }
                                    }
                                } catch {
                                    Write-Report ("    [提示] 无法读取进程模块（权限不足或32/64位架构差异）: {0}" -f $_.Exception.Message)
                                }
                            }

                            if ($null -ne $anchorDt) {
                                $hitAnchors += @{
                                    Pid = $pidStr
                                    Path = $exePath
                                    Anchor = $anchorDt
                                    ExeCreated = $exeCreateDt
                                    DirCreated = $dirCreateDt
                                }
                            }
                        } else {
                            $noProcMsg = "  [提示] 进程已迅速退出或当前权限不足以读取该 PID 详情。"
                            Write-Host $noProcMsg -ForegroundColor Yellow
                            Write-Report $noProcMsg
                        }
                    }
                } else {
                    $seenHits[$hitKey].LastSeen = $nowStr
                    $seenHits[$hitKey].Count = $seenHits[$hitKey].Count + 1
                }
            }
        }
        Start-Sleep -Milliseconds $IntervalMs
    }
} finally {
    $sw.Stop()
}

Write-Host ""
Write-Host "[3/3] 正在生成汇总与入侵入口溯源报告..." -ForegroundColor Cyan
$dnsEndHits = Get-DnsAndArpSnapshot -StageName "结束时"

Write-Report ""
Write-Report "=== 命中汇总 ==="
if ($seenHits.Count -eq 0) {
    Write-Report "监控期间未捕获到目标外联连接。"
    Write-Report "[提醒] 部分木马心跳/回连间隔可能长达十几至数十分钟，单次 3 分钟未命中不代表终端绝对安全。"
    Write-Report "       若总是在窗口期监测不到且网络侧仍有告警，请多次监测或延长监控时长："
    Write-Report "       - 监控 1 小时 : powershell -NoProfile -ExecutionPolicy Bypass -File `".\ip_monitor.ps1`" -DurationSeconds 3600"
    Write-Report "       - 持续挂机监控: powershell -NoProfile -ExecutionPolicy Bypass -File `".\ip_monitor.ps1`" -DurationSeconds 0 (按 Ctrl+C 停止)"
    Write-Report "       同时请重点复核上方 [1]~[4] 的开机自启、服务、计划任务与近期新增文件。"
} else {
    foreach ($k in $seenHits.Keys) {
        $item = $seenHits[$k]
        Write-Report ("{0} {1} -> {2} ({3}) | PID={4} | 首次={5} | 末次={6} | 捕获次数={7}" -f `
            $item.Proto, $item.Local, $item.Foreign, $item.State, $item.Pid, $item.FirstSeen, $item.LastSeen, $item.Count)
    }
}

# 5. 入侵入口与落地溯源分析
Write-Report ""
Write-Report "=== 入侵入口与落地溯源分析 ==="
$nowEnd = Get-Date
$anchorT0 = $null
if ($hitAnchors.Count -gt 0) {
    foreach ($ha in $hitAnchors) {
        if ($null -eq $anchorT0 -or $ha.Anchor -lt $anchorT0) {
            $anchorT0 = $ha.Anchor
        }
    }
    Write-Report ("溯源模式   : 已命中外联样本，以最早落地时间锚点 T0 = {0} 向前回溯" -f (Format-SafeDate $anchorT0))
    foreach ($ha in $hitAnchors) {
        Write-Report ("  - 命中锚点 PID={0} | 最早落地:{1} | 程序创建:{2} | 目录创建:{3} | 路径:{4}" -f `
            $ha.Pid, (Format-SafeDate $ha.Anchor), (Format-SafeDate $ha.ExeCreated), (Format-SafeDate $ha.DirCreated), $ha.Path)
    }
    $fileWinStart = $anchorT0.AddHours(-24)
    $fileWinEnd = $anchorT0.AddMinutes(10)
    $pfWinStart = $anchorT0.AddMinutes(-10)
    $pfWinEnd = $anchorT0.AddMinutes(10)
    $logWinStart = $anchorT0.AddHours(-24)
    $logWinEnd = $anchorT0.AddHours(1)
} else {
    Write-Report "溯源模式   : 监控期间未命中外联，自动回退为近 7 天入口概览（下载/IM/远程登录/USB记录）"
    $fileWinStart = $nowEnd.AddDays(-7)
    $fileWinEnd = $nowEnd
    $logWinStart = $nowEnd.AddDays(-7)
    $logWinEnd = $nowEnd
}

Write-Report ""
Write-Report ("--- [A] 时间窗内高频入口目录文件 ({0} ~ {1}) ---" -f (Format-SafeDate $fileWinStart), (Format-SafeDate $fileWinEnd))
$entryExts = @(".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".lnk", ".dll", ".doc", ".docx", ".xls", ".xlsx", ".pdf")
$entryRoots = New-Object System.Collections.ArrayList
$dlDir = Join-Path $env:USERPROFILE "Downloads"
$dtDir = [Environment]::GetFolderPath("Desktop")
$docsDir = [Environment]::GetFolderPath("MyDocuments")
if (Test-Path -LiteralPath $dlDir -PathType Container -ErrorAction SilentlyContinue) { [void]$entryRoots.Add(@($dlDir, 3)) }
if ($dtDir -and (Test-Path -LiteralPath $dtDir -PathType Container -ErrorAction SilentlyContinue)) { [void]$entryRoots.Add(@($dtDir, 2)) }
if ($docsDir -and (Test-Path -LiteralPath $docsDir -PathType Container -ErrorAction SilentlyContinue)) {
    $imSpecs = @(
        @("WeChat Files", "FileStorage\File", 4),
        @("xwechat_files", "msg\file", 4),
        @("WXWork", "Cache\File", 4),
        @("Tencent Files", "FileRecv", 3)
    )
    foreach ($spec in $imSpecs) {
        $baseIm = Join-Path $docsDir $spec[0]
        if (Test-Path -LiteralPath $baseIm -PathType Container -ErrorAction SilentlyContinue) {
            $acctDirs = @(Get-ChildItem -LiteralPath $baseIm -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })
            foreach ($ad in $acctDirs) {
                $targetSub = Join-Path $ad.FullName $spec[1]
                if (Test-Path -LiteralPath $targetSub -PathType Container -ErrorAction SilentlyContinue) {
                    [void]$entryRoots.Add(@($targetSub, [int]$spec[2]))
                }
            }
        }
    }
    $dingDir = Join-Path $docsDir "DingTalk"
    if (Test-Path -LiteralPath $dingDir -PathType Container -ErrorAction SilentlyContinue) {
        [void]$entryRoots.Add(@($dingDir, 3))
    }
}
if ($env:TEMP -and (Test-Path -LiteralPath $env:TEMP -PathType Container -ErrorAction SilentlyContinue)) {
    [void]$entryRoots.Add(@($env:TEMP, 2))
    $arcTempDirs = @(Get-ChildItem -LiteralPath $env:TEMP -ErrorAction SilentlyContinue | Where-Object {
        $_.PSIsContainer -and ($_.Name -match '^(Rar\$|7z|wz|WinZip)')
    })
    foreach ($atd in $arcTempDirs) {
        [void]$entryRoots.Add(@($atd.FullName, 3))
    }
}

$entryMap = @{}
foreach ($er in $entryRoots) {
    $foundEntries = @(Get-RecentFilesFast -RootDir ([string]$er[0]) -CutoffStart $fileWinStart -CutoffEnd $fileWinEnd -Extensions $entryExts -MaxDepth ([int]$er[1]) -MaxPerDir 8 -MaxTotal 150 -ExcludeDllNoise $true)
    foreach ($fe in $foundEntries) {
        if (-not $entryMap.ContainsKey($fe.FullName)) {
            $entryMap[$fe.FullName] = $fe
        }
    }
}
$entryList = @($entryMap.Values | Sort-Object { if ($_.CreationTime -gt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime } } -Descending | Select-Object -First 40)
if ($entryList.Count -eq 0) {
    Write-Report "  (时间窗内未在下载/桌面/IM接收/解压临时目录发现相关文件)"
} else {
    foreach ($ef in $entryList) {
        $eMotw = Get-ZoneIdentifierInfo -FilePath $ef.FullName
        $eMotwTag = if ($eMotw) { " | MotW:" + $eMotw } else { "" }
        Write-Report ("  创建:{0} | 修改:{1} | {2} bytes | {3}{4}" -f `
            (Format-SafeDate $ef.CreationTime), (Format-SafeDate $ef.LastWriteTime), $ef.Length, $ef.FullName, $eMotwTag)
    }
}

Write-Report ""
Write-Report "--- [B] Windows 最近打开记录 (Recent .lnk, 最多25条) ---"
$recentDir = Join-Path $env:APPDATA "Microsoft\Windows\Recent"
$recentLinks = @()
if (Test-Path -LiteralPath $recentDir -PathType Container -ErrorAction SilentlyContinue) {
    $recentLinks = @(Get-ChildItem -LiteralPath $recentDir -Filter "*.lnk" -ErrorAction SilentlyContinue | Where-Object {
        ($_.CreationTime -ge $fileWinStart -and $_.CreationTime -le $fileWinEnd) -or
        ($_.LastWriteTime -ge $fileWinStart -and $_.LastWriteTime -le $fileWinEnd)
    } | Sort-Object LastWriteTime -Descending | Select-Object -First 25)
}
if ($recentLinks.Count -eq 0) {
    Write-Report "  (时间窗内无 Recent 快捷方式记录)"
} else {
    $wshObj = $null
    try { $wshObj = New-Object -ComObject WScript.Shell } catch {}
    foreach ($rl in $recentLinks) {
        $lnkTarget = Resolve-LnkTarget -LnkPath $rl.FullName -WshShell $wshObj
        Write-Report ("  {0} | {1} -> {2}" -f (Format-SafeDate $rl.LastWriteTime), $rl.Name, $lnkTarget)
    }
}

Write-Report ""
Write-Report "--- [C] 落地时刻前后 Prefetch 执行痕迹 ---"
if ($null -eq $anchorT0) {
    Write-Report "  (未命中外联样本，跳过窄窗口 Prefetch 回溯)"
} else {
    $pfDir = Join-Path $env:SystemRoot "Prefetch"
    if (-not (Test-Path -LiteralPath $pfDir -PathType Container -ErrorAction SilentlyContinue)) {
        Write-Report "  (Prefetch 目录不存在或当前权限无法访问)"
    } else {
        $pfItems = @(Get-ChildItem -LiteralPath $pfDir -Filter "*.pf" -ErrorAction SilentlyContinue | Where-Object {
            ($_.CreationTime -ge $pfWinStart -and $_.CreationTime -le $pfWinEnd) -or
            ($_.LastWriteTime -ge $pfWinStart -and $_.LastWriteTime -le $pfWinEnd)
        } | Sort-Object LastWriteTime -Descending | Select-Object -First 30)
        if ($pfItems.Count -eq 0) {
            Write-Report ("  (在 {0} ~ {1} 窗口内无 Prefetch 记录或未开启 Prefetch)" -f (Format-SafeDate $pfWinStart), (Format-SafeDate $pfWinEnd))
        } else {
            foreach ($pfi in $pfItems) {
                Write-Report ("  创建:{0} | 末次运行:{1} | {2}" -f (Format-SafeDate $pfi.CreationTime), (Format-SafeDate $pfi.LastWriteTime), $pfi.Name)
            }
        }
    }
}

Write-Report ""
Write-Report ("--- [D] 关键安全与持久化事件日志 ({0} ~ {1}) ---" -f (Format-SafeDate $logWinStart), (Format-SafeDate $logWinEnd))
if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
    Write-Report "  (当前 PowerShell 环境不支持 Get-WinEvent)"
} else {
    # 1. Security 4624 (网络/RDP 登录)
    Write-Report "  [1] 外部/远程登录 (Security Event 4624, LogonType=3/10, 最多15条):"
    if (-not $isAdmin) {
        Write-Report "    (当前非管理员权限，跳过 Security 日志读取)"
    } else {
        try {
            $secEvts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $logWinStart; EndTime = $logWinEnd } -MaxEvents 400 -ErrorAction Stop)
            $secShown = 0
            foreach ($ev in $secEvts) {
                $x = [xml]$ev.ToXml()
                $dataMap = @{}
                foreach ($d in $x.Event.EventData.Data) { $dataMap[$d.Name] = [string]$d.'#text' }
                $lt = $dataMap['LogonType']
                if (@("3", "10") -notcontains $lt) { continue }
                $user = $dataMap['TargetUserName']
                $dom = $dataMap['TargetDomainName']
                $srcIp = $dataMap['IpAddress']
                if ([string]::IsNullOrEmpty($user) -or $user -eq "ANONYMOUS LOGON" -or $user.EndsWith('$')) { continue }
                if ([string]::IsNullOrEmpty($srcIp) -or $srcIp -eq "-" -or $srcIp -eq "127.0.0.1" -or $srcIp -eq "::1") { continue }
                $ltLabel = if ($lt -eq "10") { "RDP(10)" } else { "网络(3)" }
                Write-Report ("    {0} | {1} | 账号:{2}\{3} | 源IP:{4}" -f (Format-SafeDate $ev.TimeCreated), $ltLabel, $dom, $user, $srcIp)
                $secShown++
                if ($secShown -ge 15) { break }
            }
            if ($secShown -eq 0) { Write-Report "    (时间窗内无外部网络或 RDP 登录记录)" }
        } catch {
            Write-Report ("    (无记录或读取失败: {0})" -f $_.Exception.Message)
        }
    }

    # 2. System 7045 (新增服务)
    Write-Report "  [2] 新增服务安装 (System Event 7045, 最多15条):"
    try {
        $svcEvts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $logWinStart; EndTime = $logWinEnd } -MaxEvents 15 -ErrorAction Stop)
        foreach ($ev in $svcEvts) {
            $x = [xml]$ev.ToXml()
            $dataMap = @{}
            foreach ($d in $x.Event.EventData.Data) { $dataMap[$d.Name] = [string]$d.'#text' }
            Write-Report ("    {0} | 服务:{1} | 路径:{2} | 账户:{3}" -f `
                (Format-SafeDate $ev.TimeCreated), $dataMap['ServiceName'], $dataMap['ImagePath'], $dataMap['AccountName'])
        }
    } catch {
        Write-Report "    (时间窗内无新增服务记录或无权读取)"
    }

    # 3. TaskScheduler 106 (新增计划任务)
    Write-Report "  [3] 新增计划任务 (TaskScheduler Event 106, 最多15条):"
    try {
        $tkEvts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106; StartTime = $logWinStart; EndTime = $logWinEnd } -MaxEvents 15 -ErrorAction Stop)
        foreach ($ev in $tkEvts) {
            $x = [xml]$ev.ToXml()
            $dataMap = @{}
            foreach ($d in $x.Event.EventData.Data) { $dataMap[$d.Name] = [string]$d.'#text' }
            Write-Report ("    {0} | 任务:{1} | 创建者:{2}" -f `
                (Format-SafeDate $ev.TimeCreated), $dataMap['TaskName'], $dataMap['UserContext'])
        }
    } catch {
        Write-Report "    (时间窗内无新增计划任务记录或日志未启用)"
    }

    # 4. Defender 1116/1117
    Write-Report "  [4] Windows Defender 威胁检测/处置 (Event 1116/1117, 最多15条):"
    try {
        $defEvts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $logWinStart; EndTime = $logWinEnd } -MaxEvents 15 -ErrorAction Stop)
        foreach ($ev in $defEvts) {
            $firstLine = ([string]$ev.Message -split "`r?`n")[0]
            if ($firstLine.Length -gt 160) { $firstLine = $firstLine.Substring(0, 160) + "..." }
            Write-Report ("    {0} | ID={1} | {2}" -f (Format-SafeDate $ev.TimeCreated), $ev.Id, $firstLine)
        }
    } catch {
        Write-Report "    (时间窗内无 Defender 告警记录或服务未启用)"
    }
}

Write-Report ""
Write-Report "--- [E] USB 移动存储接入记录 (USBSTOR, 最多20条) ---"
$usbRegPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
if (Test-Path $usbRegPath) {
    $usbCount = 0
    $devClasses = @(Get-ChildItem -Path $usbRegPath -ErrorAction SilentlyContinue)
    foreach ($dc in $devClasses) {
        $instances = @(Get-ChildItem -Path $dc.PSPath -ErrorAction SilentlyContinue)
        foreach ($inst in $instances) {
            $props = Get-ItemProperty -Path $inst.PSPath -ErrorAction SilentlyContinue
            $fname = if ($props -and $props.FriendlyName) { $props.FriendlyName } else { $dc.PSChildName }
            Write-Report ("  设备: {0} | 序列/实例: {1}" -f $fname, $inst.PSChildName)
            $usbCount++
            if ($usbCount -ge 20) { break }
        }
        if ($usbCount -ge 20) { break }
    }
    if ($usbCount -eq 0) { Write-Report "  (无 USB 存储设备接入记录)" }
} else {
    Write-Report "  (未发现 USBSTOR 注册表项)"
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
if ($seenHits.Count -gt 0 -or $dnsStartHits -gt 0 -or $dnsEndHits -gt 0) {
    Write-Host "【发现异常外联或DNS记录！】" -ForegroundColor Red
    Write-Host "请立即执行以下操作：" -ForegroundColor Red
    Write-Host "  1. 先断开电脑网络（拔掉网线 或 关闭 Wi-Fi）" -ForegroundColor Red
    Write-Host "  2. 暂不要关机，也不要立刻用杀软删除文件（保留现场便于溯源）" -ForegroundColor Red
    Write-Host "  3. 将下方报告文件发送给安全管理员 / 网管：" -ForegroundColor Red
} else {
    Write-Host "【监控期间未发现外联命中】" -ForegroundColor Green
    Write-Host "排查已完成，请将下方报告文件发给安全管理员 / 网管进行静态启动项复核：" -ForegroundColor Green
    Write-Host ""
    Write-Host "[提醒] 部分木马外联间隔可能长达十几至数十分钟，单次 3 分钟未抓到不代表完全安全！" -ForegroundColor Yellow
    Write-Host "       若总监测不到但出口仍有告警，建议多跑几次或挂机延长监控（Ctrl+C 可随时停止）：" -ForegroundColor Yellow
    Write-Host "       - 监控 1 小时 : powershell -ExecutionPolicy Bypass -File `".\ip_monitor.ps1`" -DurationSeconds 3600" -ForegroundColor DarkYellow
    Write-Host "       - 持续挂机监控: powershell -ExecutionPolicy Bypass -File `".\ip_monitor.ps1`" -DurationSeconds 0" -ForegroundColor DarkYellow
}
Write-Host ("报告保存位置: {0}" -f $ReportFile) -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Cyan
