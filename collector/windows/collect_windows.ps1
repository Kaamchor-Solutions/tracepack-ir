[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$CaseId,

    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputRoot,

    [Parameter(Mandatory=$false)]
    [string]$Profile = ".\collection_profile.standard.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Continue"

$CollectorVersion = "0.1.0"
$ToolName = "TracePack IR"
$Script:Warnings = New-Object System.Collections.Generic.List[string]
$Script:Errors = New-Object System.Collections.Generic.List[string]
$Script:ManifestFiles = New-Object System.Collections.Generic.List[object]
$Script:HostOutput = $null
$Script:LogPath = $null

function Get-UtcStamp {
    return (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

function Write-CollectorLog {
    param([string]$Message)
    $line = "$(Get-UtcStamp) $Message"
    Write-Host $line
    if ($Script:LogPath) {
        Add-Content -Path $Script:LogPath -Value $line -Encoding UTF8
    }
}

function Add-WarningMessage {
    param([string]$Message)
    $Script:Warnings.Add($Message) | Out-Null
    Write-CollectorLog "WARNING: $Message"
}

function Add-ErrorMessage {
    param([string]$Message)
    $Script:Errors.Add($Message) | Out-Null
    Write-CollectorLog "ERROR: $Message"
}

function Write-JsonFile {
    param(
        [string]$Path,
        [object]$Data,
        [int]$Depth = 8
    )
    try {
        $Data | ConvertTo-Json -Depth $Depth | Set-Content -Path $Path -Encoding UTF8
    } catch {
        Add-ErrorMessage "Failed to write JSON $Path : $($_.Exception.Message)"
    }
}

function Convert-EventFields {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    $fields = [ordered]@{}
    try {
        [xml]$xml = $Event.ToXml()
        foreach ($item in $xml.Event.EventData.Data) {
            $name = [string]$item.Name
            if ([string]::IsNullOrWhiteSpace($name)) {
                $name = "Property$($fields.Count)"
            }
            $fields[$name] = [string]$item.'#text'
        }
        foreach ($item in $xml.Event.UserData.ChildNodes) {
            foreach ($child in $item.ChildNodes) {
                $fields[[string]$child.Name] = [string]$child.InnerText
            }
        }
    } catch {
        $fields["parse_error"] = $_.Exception.Message
    }
    return $fields
}

function New-EventSummary {
    param(
        [System.Diagnostics.Eventing.Reader.EventRecord]$Event,
        [string]$Source,
        [string]$RawRef
    )
    $message = ""
    try {
        $message = [string]$Event.FormatDescription()
    } catch {
        $message = ""
    }
    if ($message.Length -gt 1200) {
        $message = $message.Substring(0, 1200) + "...<truncated>"
    }
    return [ordered]@{
        timestamp_utc = $Event.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        host = $env:COMPUTERNAME
        source = $Source
        event_id = $Event.Id
        provider = $Event.ProviderName
        level = $Event.LevelDisplayName
        user = $null
        message_excerpt = $message
        fields = Convert-EventFields -Event $Event
        raw_ref = $RawRef
    }
}

function Add-FileToManifest {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }
    try {
        $file = Get-Item -LiteralPath $Path
        $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $Path
        $relative = Resolve-Path -LiteralPath $Path | ForEach-Object {
            $_.Path.Substring($Script:HostOutput.Length).TrimStart('\')
        }
        $Script:ManifestFiles.Add([ordered]@{
            path = $relative.Replace('\', '/')
            sha256 = $hash.Hash.ToLowerInvariant()
            size_bytes = [int64]$file.Length
            collected = $true
            notes = ""
        }) | Out-Null
    } catch {
        Add-ErrorMessage "Failed to hash $Path : $($_.Exception.Message)"
    }
}

function Export-EventLogIfPresent {
    param(
        [string]$LogName,
        [string]$FileName
    )
    $dest = Join-Path $Script:HostOutput "exported_event_logs\$FileName"
    try {
        $list = & wevtutil.exe gl $LogName 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $list) {
            Add-WarningMessage "Event log not present or not accessible: $LogName"
            return
        }
        & wevtutil.exe epl $LogName $dest 2>$null
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $dest)) {
            Write-CollectorLog "Exported event log $LogName"
        } else {
            Add-WarningMessage "Could not export event log: $LogName"
        }
    } catch {
        Add-WarningMessage "Could not export event log $LogName : $($_.Exception.Message)"
    }
}

function Write-EventSummaries {
    param([object]$ProfileData)
    $summaryPath = Join-Path $Script:HostOutput "event_summaries.jsonl"
    $startTime = (Get-Date).AddDays(-1 * [int]$ProfileData.days_back)
    $limit = [int]$ProfileData.event_limit_per_log
    $targets = @(
        @{Name="Security"; Ids=@(4624,4625,4634,4648,4672,4688,4697,4698,4702,4720,4722,4724,4728,4732,4738,4740,4768,4769,4776,5140,5145,1102); File="exported_event_logs/Security.evtx"},
        @{Name="System"; Ids=@(7045); File="exported_event_logs/System.evtx"},
        @{Name="Microsoft-Windows-PowerShell/Operational"; Ids=@(4103,4104); File="exported_event_logs/Microsoft-Windows-PowerShell%4Operational.evtx"},
        @{Name="Microsoft-Windows-Sysmon/Operational"; Ids=@(1,3,7,8,10,11,12,13,14,15,17,18,22); File="exported_event_logs/Microsoft-Windows-Sysmon%4Operational.evtx.optional"},
        @{Name="Microsoft-Windows-Windows Defender/Operational"; Ids=@(1116,1117,5007); File="exported_event_logs/Microsoft-Windows-Windows Defender%4Operational.evtx.optional"},
        @{Name="Microsoft-Windows-TaskScheduler/Operational"; Ids=@(106,140,200); File="exported_event_logs/Microsoft-Windows-TaskScheduler%4Operational.evtx.optional"},
        @{Name="Microsoft-Windows-WMI-Activity/Operational"; Ids=@(5857,5858,5860,5861); File="exported_event_logs/Microsoft-Windows-WMI-Activity%4Operational.evtx.optional"}
    )
    New-Item -ItemType File -Path $summaryPath -Force | Out-Null
    foreach ($target in $targets) {
        try {
            $filter = @{LogName=$target.Name; Id=$target.Ids; StartTime=$startTime}
            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $limit -ErrorAction Stop
            foreach ($event in $events) {
                $summary = New-EventSummary -Event $event -Source $target.Name -RawRef $target.File
                $json = $summary | ConvertTo-Json -Depth 8 -Compress
                Add-Content -Path $summaryPath -Value $json -Encoding UTF8
            }
        } catch {
            Add-WarningMessage "Could not summarize events from $($target.Name): $($_.Exception.Message)"
        }
    }
}

function Expand-ProfilePath {
    param([string]$PathText)
    return [Environment]::ExpandEnvironmentVariables($PathText)
}

function Resolve-CandidateFilePath {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }
    $expanded = [Environment]::ExpandEnvironmentVariables($Text).Trim()
    $candidate = $expanded.Trim('"')
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        return (Get-Item -LiteralPath $candidate).FullName
    }
    $quoted = [regex]::Match($expanded, '"([^"]+\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|lnk|msi))"', "IgnoreCase")
    if ($quoted.Success -and (Test-Path -LiteralPath $quoted.Groups[1].Value -PathType Leaf)) {
        return (Get-Item -LiteralPath $quoted.Groups[1].Value).FullName
    }
    $unquoted = [regex]::Match($expanded, '([A-Za-z]:\\[^\s"]+\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|lnk|msi))', "IgnoreCase")
    if ($unquoted.Success -and (Test-Path -LiteralPath $unquoted.Groups[1].Value -PathType Leaf)) {
        return (Get-Item -LiteralPath $unquoted.Groups[1].Value).FullName
    }
    return $null
}

function Add-HashRecordIfEligible {
    param(
        [string]$PathText,
        [string]$Source,
        [string]$HashPath,
        [int64]$LimitBytes
    )
    $candidate = Resolve-CandidateFilePath -Text $PathText
    if (-not $candidate) {
        return
    }
    try {
        $item = Get-Item -LiteralPath $candidate -ErrorAction Stop
        if ($item.Length -gt $LimitBytes) {
            Add-WarningMessage "Skipped hashing persistence reference over size limit: $candidate"
            return
        }
        $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $candidate
        $hashRecord = [ordered]@{
            path = $item.FullName
            sha256 = $hash.Hash.ToLowerInvariant()
            size_bytes = [int64]$item.Length
            modified_utc = $item.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
            source = $Source
        }
        Add-Content -Path $HashPath -Value (($hashRecord | ConvertTo-Json -Compress)) -Encoding UTF8
    } catch {
        Add-WarningMessage "Could not hash persistence reference $PathText : $($_.Exception.Message)"
    }
}

function Collect-RecentFileMetadata {
    param([object]$ProfileData)
    $metadataPath = Join-Path $Script:HostOutput "recent_file_metadata.jsonl"
    $hashPath = Join-Path $Script:HostOutput "file_hashes.jsonl"
    New-Item -ItemType File -Path $metadataPath -Force | Out-Null
    New-Item -ItemType File -Path $hashPath -Force | Out-Null
    $extensions = @($ProfileData.hash_extensions)
    $limitBytes = [int64]$ProfileData.hash_size_limit_mb * 1024 * 1024
    $maxHashes = [int]$ProfileData.max_file_hashes
    $hashCount = 0
    foreach ($rawPath in @($ProfileData.high_risk_paths)) {
        $root = Expand-ProfilePath -PathText ([string]$rawPath)
        if (-not (Test-Path -LiteralPath $root)) {
            continue
        }
        try {
            Get-ChildItem -LiteralPath $root -File -Recurse -ErrorAction SilentlyContinue |
                Select-Object -First 500 |
                ForEach-Object {
                    $item = $_
                    $record = [ordered]@{
                        path = $item.FullName
                        size_bytes = [int64]$item.Length
                        created_utc = $item.CreationTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
                        modified_utc = $item.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
                        extension = $item.Extension
                        content_collected = $false
                    }
                    Add-Content -Path $metadataPath -Value (($record | ConvertTo-Json -Compress)) -Encoding UTF8
                    if ($hashCount -lt $maxHashes -and $item.Length -le $limitBytes -and $extensions -contains $item.Extension.ToLowerInvariant()) {
                        try {
                            $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $item.FullName
                            $hashRecord = [ordered]@{
                                path = $item.FullName
                                sha256 = $hash.Hash.ToLowerInvariant()
                                size_bytes = [int64]$item.Length
                                modified_utc = $item.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
                                source = "targeted high-risk metadata path"
                            }
                            Add-Content -Path $hashPath -Value (($hashRecord | ConvertTo-Json -Compress)) -Encoding UTF8
                            $hashCount += 1
                        } catch {
                            Add-WarningMessage "Could not hash $($item.FullName): $($_.Exception.Message)"
                        }
                    }
                }
        } catch {
            Add-WarningMessage "Could not enumerate $root : $($_.Exception.Message)"
        }
    }
}

function Collect-PersistenceReferenceHashes {
    param([object]$ProfileData)
    $hashPath = Join-Path $Script:HostOutput "file_hashes.jsonl"
    if (-not (Test-Path -LiteralPath $hashPath)) {
        New-Item -ItemType File -Path $hashPath -Force | Out-Null
    }
    $limitBytes = [int64]$ProfileData.hash_size_limit_mb * 1024 * 1024
    $sources = @(
        @{Path="scheduled_tasks.json"; Source="scheduled task action"; Fields=@("action_path", "execute", "command", "Actions")},
        @{Path="services.json"; Source="service binary path"; Fields=@("PathName", "path_name", "binary_path", "BinaryPathName")},
        @{Path="registry_persistence.json"; Source="registry persistence"; Fields=@("data", "value_data", "command")},
        @{Path="autoruns_summary.json"; Source="autorun entry"; Fields=@("path", "target", "command", "data")}
    )
    foreach ($source in $sources) {
        $path = Join-Path $Script:HostOutput $source.Path
        if (-not (Test-Path -LiteralPath $path)) {
            continue
        }
        try {
            $data = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            $rows = New-Object System.Collections.Generic.List[object]
            if ($data -is [System.Array]) {
                foreach ($row in $data) { $rows.Add($row) | Out-Null }
            } else {
                foreach ($prop in $data.PSObject.Properties) {
                    if ($prop.Value -is [System.Array]) {
                        foreach ($row in $prop.Value) { $rows.Add($row) | Out-Null }
                    }
                }
            }
            foreach ($row in $rows) {
                foreach ($field in $source.Fields) {
                    if ($row.PSObject.Properties.Name -contains $field) {
                        Add-HashRecordIfEligible -PathText ([string]$row.$field) -Source $source.Source -HashPath $hashPath -LimitBytes $limitBytes
                    }
                }
            }
        } catch {
            Add-WarningMessage "Could not inspect persistence references in $($source.Path): $($_.Exception.Message)"
        }
    }
}

function Collect-RegistryPersistence {
    $entries = New-Object System.Collections.Generic.List[object]
    $keys = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    )
    foreach ($key in $keys) {
        if (-not (Test-Path $key)) {
            continue
        }
        try {
            $props = Get-ItemProperty -Path $key
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -like "PS*") {
                    continue
                }
                $entries.Add([ordered]@{
                    key = $key
                    value_name = $prop.Name
                    data = [string]$prop.Value
                    last_write_utc = $null
                }) | Out-Null
            }
        } catch {
            Add-WarningMessage "Could not read registry key $key : $($_.Exception.Message)"
        }
    }
    Write-JsonFile -Path (Join-Path $Script:HostOutput "registry_persistence.json") -Data @{run_keys=$entries; runonce_keys=@()} -Depth 8
}

function Collect-StartupFolders {
    $items = New-Object System.Collections.Generic.List[object]
    $paths = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    foreach ($path in $paths) {
        if (-not (Test-Path -LiteralPath $path)) {
            continue
        }
        Get-ChildItem -LiteralPath $path -File -ErrorAction SilentlyContinue | ForEach-Object {
            $items.Add([ordered]@{
                name = $_.Name
                path = $_.FullName
                size_bytes = [int64]$_.Length
                modified_utc = $_.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
            }) | Out-Null
        }
    }
    Write-JsonFile -Path (Join-Path $Script:HostOutput "autoruns_summary.json") -Data @{startup_folders=$items; run_keys=@()} -Depth 8
}

function Collect-SystemState {
    try {
        Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine |
            ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Script:HostOutput "processes.json") -Encoding UTF8
    } catch { Add-WarningMessage "Could not collect processes: $($_.Exception.Message)" }

    try {
        Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName |
            ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Script:HostOutput "services.json") -Encoding UTF8
    } catch { Add-WarningMessage "Could not collect services: $($_.Exception.Message)" }

    try {
        Get-ScheduledTask | ForEach-Object {
            [ordered]@{
                task_name = $_.TaskName
                task_path = $_.TaskPath
                state = $_.State
                author = $_.Author
                action_path = ($_.Actions | Select-Object -First 1).Execute
                action_arguments = ($_.Actions | Select-Object -First 1).Arguments
            }
        } | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Script:HostOutput "scheduled_tasks.json") -Encoding UTF8
    } catch { Add-WarningMessage "Could not collect scheduled tasks: $($_.Exception.Message)" }

    try {
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $processById = @{}
            Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
                $processById[[int]$_.ProcessId] = $_
            }
            Get-NetTCPConnection | ForEach-Object {
                $proc = $processById[[int]$_.OwningProcess]
                [ordered]@{
                    LocalAddress = $_.LocalAddress
                    LocalPort = $_.LocalPort
                    RemoteAddress = $_.RemoteAddress
                    RemotePort = $_.RemotePort
                    State = $_.State
                    OwningProcess = $_.OwningProcess
                    OwningProcessName = if ($proc) { $proc.Name } else { $null }
                    process_path = if ($proc) { $proc.ExecutablePath } else { $null }
                }
            } |
                ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Script:HostOutput "network_connections.json") -Encoding UTF8
        } else {
            @() | ConvertTo-Json | Set-Content -Path (Join-Path $Script:HostOutput "network_connections.json") -Encoding UTF8
        }
    } catch { Add-WarningMessage "Could not collect network connections: $($_.Exception.Message)" }

    try {
        $users = Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name,Enabled,LastLogon
        $groups = Get-LocalGroup -ErrorAction SilentlyContinue | Select-Object Name,Description
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Select-Object Name,ObjectClass,PrincipalSource
        Write-JsonFile -Path (Join-Path $Script:HostOutput "users_groups.json") -Data @{users=$users; groups=$groups; local_administrators=$admins} -Depth 6
    } catch { Add-WarningMessage "Could not collect users/groups: $($_.Exception.Message)" }

    try {
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            $status = Get-MpComputerStatus
            $threats = @()
            if (Get-Command Get-MpThreat -ErrorAction SilentlyContinue) {
                $threats = Get-MpThreat -ErrorAction SilentlyContinue
            }
            Write-JsonFile -Path (Join-Path $Script:HostOutput "defender_status.json") -Data @{status=$status; threat_history=$threats} -Depth 8
        } else {
            Write-JsonFile -Path (Join-Path $Script:HostOutput "defender_status.json") -Data @{available=$false; threat_history=@()} -Depth 4
        }
    } catch { Add-WarningMessage "Could not collect Defender status: $($_.Exception.Message)" }

    try {
        Write-JsonFile -Path (Join-Path $Script:HostOutput "powershell_history_metadata.json") -Data @{
            history_files_present = [bool](Test-Path "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")
            content_collected = $false
            notes = "TracePack IR records only metadata for PowerShell history in V1."
        } -Depth 4
    } catch { Add-WarningMessage "Could not collect PowerShell history metadata: $($_.Exception.Message)" }
}

function Collect-DnsCache {
    param([object]$ProfileData)
    if (-not [bool]$ProfileData.collect_dns_cache) {
        Write-JsonFile -Path (Join-Path $Script:HostOutput "dns_cache.json") -Data @{collected=$false; reason="disabled by profile"; entries=@()} -Depth 4
        return
    }
    try {
        if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
            $entries = Get-DnsClientCache -ErrorAction Stop | Select-Object Entry,Name,Type,Data,TimeToLive,Status |
                Select-Object -First 500
            Write-JsonFile -Path (Join-Path $Script:HostOutput "dns_cache.json") -Data @{collected=$true; entries=$entries} -Depth 6
        } else {
            Write-JsonFile -Path (Join-Path $Script:HostOutput "dns_cache.json") -Data @{collected=$false; reason="Get-DnsClientCache unavailable"; entries=@()} -Depth 4
        }
    } catch {
        Add-WarningMessage "Could not collect DNS cache metadata: $($_.Exception.Message)"
        Write-JsonFile -Path (Join-Path $Script:HostOutput "dns_cache.json") -Data @{collected=$false; reason=$_.Exception.Message; entries=@()} -Depth 4
    }
}

function Collect-WmiPersistence {
    $result = [ordered]@{
        event_filters = @()
        event_consumers = @()
        filter_to_consumer_bindings = @()
    }
    try {
        $result.event_filters = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop |
            Select-Object Name,Query,EventNamespace,CreatorSID)
    } catch { Add-WarningMessage "Could not collect WMI event filters: $($_.Exception.Message)" }
    try {
        $result.event_consumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop |
            Select-Object Name,CreatorSID,CommandLineTemplate,ExecutablePath,ScriptText)
    } catch { Add-WarningMessage "Could not collect WMI event consumers: $($_.Exception.Message)" }
    try {
        $result.filter_to_consumer_bindings = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop |
            Select-Object Filter,Consumer,CreatorSID)
    } catch { Add-WarningMessage "Could not collect WMI filter-consumer bindings: $($_.Exception.Message)" }
    Write-JsonFile -Path (Join-Path $Script:HostOutput "wmi_persistence.json") -Data $result -Depth 8
}

function Collect-PrefetchMetadata {
    param([object]$ProfileData)
    if (-not [bool]$ProfileData.collect_prefetch_metadata) {
        Write-JsonFile -Path (Join-Path $Script:HostOutput "prefetch_metadata.json") -Data @{collected=$false; reason="disabled by profile"; entries=@()} -Depth 4
        return
    }
    try {
        $prefetchRoot = Join-Path $env:WINDIR "Prefetch"
        if (Test-Path -LiteralPath $prefetchRoot) {
            $entries = Get-ChildItem -LiteralPath $prefetchRoot -File -ErrorAction SilentlyContinue |
                Select-Object -First 500 -Property Name,Length,CreationTimeUtc,LastWriteTimeUtc
            Write-JsonFile -Path (Join-Path $Script:HostOutput "prefetch_metadata.json") -Data @{collected=$true; entries=$entries; content_collected=$false} -Depth 6
        } else {
            Write-JsonFile -Path (Join-Path $Script:HostOutput "prefetch_metadata.json") -Data @{collected=$false; reason="prefetch directory unavailable"; entries=@()} -Depth 4
        }
    } catch {
        Add-WarningMessage "Could not collect Prefetch metadata: $($_.Exception.Message)"
        Write-JsonFile -Path (Join-Path $Script:HostOutput "prefetch_metadata.json") -Data @{collected=$false; reason=$_.Exception.Message; entries=@()} -Depth 4
    }
}

function Collect-InstalledPrograms {
    param([object]$ProfileData)
    if (-not [bool]$ProfileData.collect_installed_programs) {
        Write-JsonFile -Path (Join-Path $Script:HostOutput "installed_programs.json") -Data @{collected=$false; reason="disabled by profile"; entries=@()} -Depth 4
        return
    }
    $entries = New-Object System.Collections.Generic.List[object]
    $keys = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
    )
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) {
            continue
        }
        try {
            Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                if ($props.DisplayName) {
                    $entries.Add([ordered]@{
                        display_name = [string]$props.DisplayName
                        display_version = [string]$props.DisplayVersion
                        publisher = [string]$props.Publisher
                        install_date = [string]$props.InstallDate
                        install_location = [string]$props.InstallLocation
                        uninstall_string_present = -not [string]::IsNullOrWhiteSpace([string]$props.UninstallString)
                    }) | Out-Null
                }
            }
        } catch {
            Add-WarningMessage "Could not collect installed programs from $key : $($_.Exception.Message)"
        }
    }
    Write-JsonFile -Path (Join-Path $Script:HostOutput "installed_programs.json") -Data @{collected=$true; entries=$entries} -Depth 6
}

try {
    $collectionStarted = Get-UtcStamp
    $resolvedOutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
    if (-not (Test-Path -LiteralPath $resolvedOutputRoot)) {
        New-Item -ItemType Directory -Path $resolvedOutputRoot -Force | Out-Null
    }
    $caseRoot = Join-Path $resolvedOutputRoot $CaseId
    New-Item -ItemType Directory -Path $caseRoot -Force | Out-Null
    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmssZ")
    $Script:HostOutput = Join-Path $caseRoot ("host_{0}_{1}" -f $env:COMPUTERNAME, $timestamp)
    New-Item -ItemType Directory -Path $Script:HostOutput -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $Script:HostOutput "exported_event_logs") -Force | Out-Null
    $Script:LogPath = Join-Path $Script:HostOutput "collector_log.txt"
    New-Item -ItemType File -Path $Script:LogPath -Force | Out-Null

    Write-CollectorLog "TracePack IR collector started. Authorized collection only. Report-only."

    $profilePath = [System.IO.Path]::GetFullPath($Profile)
    if (-not (Test-Path -LiteralPath $profilePath)) {
        throw "Profile file not found: $profilePath"
    }
    $profileData = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
    $scriptHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    if (-not $isAdmin) {
        Add-WarningMessage "Collector is not running as administrator; some evidence may be unavailable."
    }

    $hostSummaryPath = Join-Path $Script:HostOutput "host_summary.json"
    $hostSummary = [ordered]@{
        schema_version = "1.0"
        case_id = $CaseId
        host_id = $env:COMPUTERNAME
        hostname = $env:COMPUTERNAME
        fqdn = $env:COMPUTERNAME
        domain = $env:USERDOMAIN
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        os_version = (Get-CimInstance Win32_OperatingSystem).Version
        timezone = (Get-TimeZone).Id
        collection_started_utc = $collectionStarted
        collection_finished_utc = $null
        collector_version = $CollectorVersion
        collector_script_sha256 = $scriptHash
        is_admin = $isAdmin
        profiles = @($profileData.name)
        warnings = @()
    }
    Write-JsonFile -Path $hostSummaryPath -Data $hostSummary -Depth 8

    if ($profileData.collect_evtx) {
        Export-EventLogIfPresent -LogName "Security" -FileName "Security.evtx"
        Export-EventLogIfPresent -LogName "System" -FileName "System.evtx"
        Export-EventLogIfPresent -LogName "Application" -FileName "Application.evtx"
        Export-EventLogIfPresent -LogName "Microsoft-Windows-PowerShell/Operational" -FileName "Microsoft-Windows-PowerShell%4Operational.evtx"
        Export-EventLogIfPresent -LogName "Microsoft-Windows-Sysmon/Operational" -FileName "Microsoft-Windows-Sysmon%4Operational.evtx.optional"
        Export-EventLogIfPresent -LogName "Microsoft-Windows-Windows Defender/Operational" -FileName "Microsoft-Windows-Windows Defender%4Operational.evtx.optional"
        Export-EventLogIfPresent -LogName "Microsoft-Windows-TaskScheduler/Operational" -FileName "Microsoft-Windows-TaskScheduler%4Operational.evtx.optional"
        Export-EventLogIfPresent -LogName "Microsoft-Windows-WMI-Activity/Operational" -FileName "Microsoft-Windows-WMI-Activity%4Operational.evtx.optional"
    }

    Write-EventSummaries -ProfileData $profileData
    Collect-SystemState
    Collect-DnsCache -ProfileData $profileData
    Collect-WmiPersistence
    Collect-PrefetchMetadata -ProfileData $profileData
    Collect-InstalledPrograms -ProfileData $profileData
    Collect-RegistryPersistence
    Collect-StartupFolders
    Collect-RecentFileMetadata -ProfileData $profileData
    Collect-PersistenceReferenceHashes -ProfileData $profileData

    $collectionFinished = Get-UtcStamp
    $hostSummary.collection_finished_utc = $collectionFinished
    $hostSummary.warnings = @($Script:Warnings)
    Write-JsonFile -Path $hostSummaryPath -Data $hostSummary -Depth 8

    Get-ChildItem -LiteralPath $Script:HostOutput -File -Recurse | Where-Object { $_.Name -ne "manifest.json" } | ForEach-Object {
        Add-FileToManifest -Path $_.FullName
    }

    $manifest = [ordered]@{
        schema_version = "1.0"
        tool_name = $ToolName
        collector_version = $CollectorVersion
        case_id = $CaseId
        collection_id = ("{0}_{1}" -f $env:COMPUTERNAME, $timestamp)
        hostname = $env:COMPUTERNAME
        fqdn = $hostSummary.fqdn
        username_running_collector = "$env:USERDOMAIN\$env:USERNAME"
        is_admin = $isAdmin
        profiles = @($profileData.name)
        collection_started_utc = $collectionStarted
        collection_finished_utc = $collectionFinished
        output_path = $Script:HostOutput
        files = @($Script:ManifestFiles)
        warnings = @($Script:Warnings)
        errors = @($Script:Errors)
        privacy_mode = "metadata_first_no_file_content"
    }
    Write-JsonFile -Path (Join-Path $Script:HostOutput "manifest.json") -Data $manifest -Depth 8
    Write-CollectorLog "Collection complete: $Script:HostOutput"
    exit 0
} catch {
    Add-ErrorMessage "Fatal collector error: $($_.Exception.Message)"
    exit 1
}
