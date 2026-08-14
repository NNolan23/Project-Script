#requires -Version 5.1


[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = (Join-Path -Path $PSScriptRoot -ChildPath "artifacts"),

    [Parameter()]
    [switch]$IncludeListening
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$logPath = $null

function Write-CollectorLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet("INFO", "WARN", "ERROR")]
        [string]$Level,

        [Parameter(Mandatory)]
        [string]$Message,

        [Parameter(Mandatory)]
        [string]$LogPath
    )

    $line = "{0}Z | {1} | {2}" -f [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"), $Level, $Message
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    Write-Verbose $line
}

function Test-IsAdministrator {
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ProcessEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ProcessId,

        [Parameter(Mandatory)]
        [hashtable]$Cache
    )

    if ($Cache.ContainsKey($ProcessId)) {
        return $Cache[$ProcessId]
    }

    $name = "<unknown>"
    $path = ""
    $sha256 = ""
    $startTimeUtc = ""

    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        $name = $process.ProcessName

        try {
            $path = [string]$process.Path
        }
        catch {
            $path = ""
        }

        try {
            $startTimeUtc = $process.StartTime.ToUniversalTime().ToString("o")
        }
        catch {
            $startTimeUtc = ""
        }

        if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            try {
                $sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
            }
            catch {
                $sha256 = ""
            }
        }
    }
    catch {
        $name = "<exited-or-inaccessible>"
    }

    $evidence = [PSCustomObject]@{
        process_name           = $name
        process_path           = $path
        process_sha256         = $sha256
        process_start_time_utc = $startTimeUtc
    }
    $Cache[$ProcessId] = $evidence
    return $evidence
}

function Export-TcpConnectionEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Destination,

        [Parameter(Mandatory)]
        [bool]$CollectorElevated,

        [Parameter()]
        [switch]$IncludeListeningSockets
    )

    $states = @("Established")
    if ($IncludeListeningSockets) {
        $states += "Listen"
    }

    $processCache = @{}
    $collectionTime = [DateTime]::UtcNow.ToString("o")
    $computerName = $env:COMPUTERNAME

    $connections = @(
        Get-NetTCPConnection -State $states -ErrorAction Stop |
            Where-Object {
                $_.RemoteAddress -notin @("0.0.0.0", "::", "*") -or $_.State -eq "Listen"
            } |
            Sort-Object -Property @("RemoteAddress", "RemotePort", "OwningProcess") |
            ForEach-Object {
                $processEvidence = Get-ProcessEvidence -ProcessId ([int]$_.OwningProcess) -Cache $processCache
                [PSCustomObject]@{
                    timestamp_utc          = $collectionTime
                    hostname               = $computerName
                    local_address          = [string]$_.LocalAddress
                    local_port             = [int]$_.LocalPort
                    remote_address         = [string]$_.RemoteAddress
                    remote_port            = [int]$_.RemotePort
                    state                  = [string]$_.State
                    owning_process_id      = [int]$_.OwningProcess
                    process_name           = $processEvidence.process_name
                    process_path           = $processEvidence.process_path
                    process_sha256         = $processEvidence.process_sha256
                    process_start_time_utc = $processEvidence.process_start_time_utc
                    collector_elevated     = $CollectorElevated
                }
            }
    )

    if ($connections.Count -gt 0) {
        $connections | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8
    }
    else {
        $header = "timestamp_utc,hostname,local_address,local_port,remote_address,remote_port,state,owning_process_id,process_name,process_path,process_sha256,process_start_time_utc,collector_elevated"
        Set-Content -LiteralPath $Destination -Value $header -Encoding UTF8
    }
    return $connections.Count
}

function Export-ServiceAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Destination
    )

    $services = @(
        Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Where-Object { $_.StartMode -eq "Auto" } |
            Sort-Object -Property @("State", "Name") |
            Select-Object -Property @(
                @{Name = "service_name"; Expression = { $_.Name }},
                @{Name = "display_name"; Expression = { $_.DisplayName }},
                @{Name = "state"; Expression = { $_.State }},
                @{Name = "start_mode"; Expression = { $_.StartMode }},
                @{Name = "service_account"; Expression = { $_.StartName }},
                @{Name = "executable_path"; Expression = { $_.PathName }},
                @{Name = "unexpected_stopped"; Expression = { $_.State -ne "Running" }}
            )
    )
    $services | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8
    return $services.Count
}

function Export-AdministratorAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Destination
    )

    $members = @(
        Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop |
            Sort-Object -Property Name |
            Select-Object -Property @(
                @{Name = "name"; Expression = { $_.Name }},
                @{Name = "object_class"; Expression = { $_.ObjectClass }},
                @{Name = "principal_source"; Expression = { $_.PrincipalSource }},
                @{Name = "sid"; Expression = { [string]$_.SID }}
            )
    )
    $members | Export-Csv -LiteralPath $Destination -NoTypeInformation -Encoding UTF8
    return $members.Count
}

function Export-NetworkConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Destination
    )

    $adapters = @(
        Get-NetIPConfiguration -ErrorAction Stop |
            Sort-Object -Property InterfaceAlias |
            ForEach-Object {
                [PSCustomObject]@{
                    interface_alias = $_.InterfaceAlias
                    interface_index = $_.InterfaceIndex
                    ipv4_addresses  = @($_.IPv4Address | ForEach-Object { $_.IPAddress })
                    ipv6_addresses  = @($_.IPv6Address | ForEach-Object { $_.IPAddress })
                    ipv4_gateway    = @($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop })
                    dns_servers     = @($_.DNSServer.ServerAddresses)
                    net_profile     = [string]$_.NetProfile.Name
                }
            }
    )
    $adapters | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Destination -Encoding UTF8
    return $adapters.Count
}

try {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).Path
    $logPath = Join-Path -Path $resolvedOutput -ChildPath "collector.log"
    Set-Content -LiteralPath $logPath -Value "" -Encoding UTF8

    $isElevated = Test-IsAdministrator
    Write-CollectorLog -Level INFO -Message "Starting read-only security artefact collection" -LogPath $logPath
    Write-CollectorLog -Level INFO -Message ("Administrator privileges: {0}" -f $isElevated) -LogPath $logPath
    if (-not $isElevated) {
        Write-Warning "Not running as Administrator. Some process paths, hashes, or group details may be unavailable."
    }

    $connectionPath = Join-Path -Path $resolvedOutput -ChildPath "connections.csv"
    $servicePath = Join-Path -Path $resolvedOutput -ChildPath "services.csv"
    $administratorPath = Join-Path -Path $resolvedOutput -ChildPath "local_administrators.csv"
    $networkPath = Join-Path -Path $resolvedOutput -ChildPath "network_configuration.json"

    $connectionCount = Export-TcpConnectionEvidence -Destination $connectionPath -CollectorElevated $isElevated -IncludeListeningSockets:$IncludeListening
    Write-CollectorLog -Level INFO -Message ("Collected {0} TCP connection records" -f $connectionCount) -LogPath $logPath

    try {
        $serviceCount = Export-ServiceAudit -Destination $servicePath
        Write-CollectorLog -Level INFO -Message ("Audited {0} automatic services" -f $serviceCount) -LogPath $logPath
    }
    catch {
        Write-CollectorLog -Level WARN -Message ("Service audit failed: {0}" -f $_.Exception.Message) -LogPath $logPath
    }

    try {
        $administratorCount = Export-AdministratorAudit -Destination $administratorPath
        Write-CollectorLog -Level INFO -Message ("Audited {0} local administrator principals" -f $administratorCount) -LogPath $logPath
    }
    catch {
        Write-CollectorLog -Level WARN -Message ("Administrator audit failed: {0}" -f $_.Exception.Message) -LogPath $logPath
    }

    try {
        $adapterCount = Export-NetworkConfiguration -Destination $networkPath
        Write-CollectorLog -Level INFO -Message ("Recorded {0} network adapter configurations" -f $adapterCount) -LogPath $logPath
    }
    catch {
        Write-CollectorLog -Level WARN -Message ("Network configuration collection failed: {0}" -f $_.Exception.Message) -LogPath $logPath
    }

    Write-CollectorLog -Level INFO -Message "Security artefact collection completed" -LogPath $logPath
    Write-Host "Collection complete: $resolvedOutput" -ForegroundColor Green
    Write-Host "TCP records: $connectionCount"
}
catch {
    $message = "Collection failed: {0}" -f $_.Exception.Message
    if ($logPath -and (Test-Path -LiteralPath $logPath)) {
        Write-CollectorLog -Level ERROR -Message $message -LogPath $logPath
    }
    throw $message
}
