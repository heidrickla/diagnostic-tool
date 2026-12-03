$global:__dt_running = $false
$global:__dt_reader = $null
$global:__dt_reading = $false
$global:__dt_continuation = $false
$global:__dt_offer = $null
$global:__dt_cancel = $null
$global:__dt_mode = $null

function global:__dt_mark($kind, $extra = '') {
    [Console]::Write(([char]27 + ']633;' + $kind + ';__DT_SHELL_TAG__' + $extra + [char]7))
}

function global:prompt {
    $ok = $?
    if ($global:__dt_running) {
        $global:__dt_running = $false
        __dt_mark 'D' (';' + [int]$ok + ';' + [long]$global:LASTEXITCODE)
    }
    Remove-Variable -Scope Global -Name __dt_run_data, __dt_block, __dt_args, __dt_id, __dt_go -ErrorAction Ignore
    __dt_mark 'A'
    'PS ' + $executionContext.SessionState.Path.CurrentLocation + '> '
}

function global:__dt_incomplete($line) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($line, [ref]$tokens, [ref]$errors)
    foreach ($errorItem in $errors) {
        if ($errorItem.IncompleteInput) { return $true }
    }
    $false
}

if ('__DT_RUN_CHANNEL__') {
    # The shell takes run data only from its own helper: every connection's server process must
    # be the helper that started this shell, whoever holds the pipe name.
    Add-Type -Namespace DiagnosticTool -Name RunPipe -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetNamedPipeServerProcessId(
    Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);
'@

    function global:__dt_from_helper($pipe) {
        $server = [uint32]0
        [DiagnosticTool.RunPipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$server) -and
            $server -eq [uint32]__DT_HELPER_PID__
    }

    function global:__dt_idle {
        if (-not $global:__dt_reading -or $global:__dt_continuation -or
            $NestedPromptLevel -ne 0 -or $null -ne $global:__dt_offer) { return }
        $line = ''
        $cursor = 0
        [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
        if ($line.Length -ne 0 -or [Console]::KeyAvailable) { return }

        $pipe = [IO.Pipes.NamedPipeClientStream]::new(
            '.', '__DT_RUN_CHANNEL__', [IO.Pipes.PipeDirection]::InOut,
            [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification)
        try {
            $pipe.Connect(1)
        } catch {
            $pipe.Dispose()
            if ($Error.Count -gt 0 -and $Error[0] -eq $_) { $Error.RemoveAt(0) }
            return
        }
        if (-not (__dt_from_helper $pipe)) {
            $pipe.Dispose()
            return
        }
        $global:__dt_offer = $pipe
        if ($global:__dt_mode -eq 'cancel') {
            $global:__dt_cancel.Cancel()
        } else {
            [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        }
    }

    # The host invokes this in global scope after the editor hands off an empty prompt.
    function global:__dt_run {
        if ($null -eq $global:__dt_offer) { return }
        try {
            $__dt_run_data = __dt_receive $global:__dt_offer
        } finally {
            $global:__dt_offer.Dispose()
            $global:__dt_offer = $null
        }
        if ($null -eq $__dt_run_data) { return }
        $__dt_block, $__dt_args, $__dt_id, $__dt_go = $__dt_run_data
        if (-not $__dt_go) {
            __dt_mark 'R' (';' + $__dt_id)
            return
        }
        $global:__dt_running = $true
        $global:LASTEXITCODE = 0
        __dt_mark 'S' (';' + $__dt_id)
        . $__dt_block @__dt_args
    }

    # The helper decides the start: the shell asks once and runs only on its go byte.
    function global:__dt_receive($pipe) {
        try {
            $reader = [IO.BinaryReader]::new($pipe)
            $length = $reader.ReadInt32()
            $bytes = $reader.ReadBytes($length)
            if ($bytes.Length -ne $length) { throw 'The script block was cut short.' }
            $run = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -ErrorAction Stop
            $block = [scriptblock]::Create($run.body)
            $params = @{}
            foreach ($param in $run.params.PSObject.Properties) { $params[$param.Name] = $param.Value }
            $id = [string]$run.authorization.exec_id
        } catch {
            if ($Error.Count -gt 0 -and $Error[0] -eq $_) { $Error.RemoveAt(0) }
            return
        }
        $go = $false
        try {
            $request = [byte[]]@(1) + [Text.Encoding]::ASCII.GetBytes($id)
            $pipe.Write($request, 0, $request.Length)
            $pipe.Flush()
            $go = $reader.ReadByte() -eq 1
        } catch {
            if ($Error.Count -gt 0 -and $Error[0] -eq $_) { $Error.RemoveAt(0) }
        }
        $block; $params; $id; $go
    }
}

# PSReadLine ships under Program Files on Windows 10 and 11, and a folder import takes its newest
# version. A fixed path keeps the elevated shell off PSModulePath's user-writable folders.
try {
    $modulePath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsPowerShell\Modules\PSReadLine'
    $compatible = Get-Module -ListAvailable "$modulePath\*\PSReadLine.psd1" |
        Where-Object {
            -not $_.PrivateData.PSData.Prerelease -and (
                ($_.Version -ge [version]'2.0' -and $_.Version -lt [version]'2.2') -or
                $_.Version -ge [version]'2.4.3')
        } | Sort-Object Version -Descending | Select-Object -First 1
    if ($null -ne $compatible) { $modulePath = $compatible.Path }
    $module = Import-Module $modulePath -PassThru -ErrorAction Stop
    Set-PSReadLineOption -EditMode Windows -HistorySaveStyle SaveNothing -ErrorAction Stop
    Set-PSReadLineKeyHandler -Key Enter -ScriptBlock {
        $line = ''
        $cursor = 0
        [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
        if (__dt_incomplete $line) {
            $global:__dt_continuation = $true
            __dt_mark 'P'
        }
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
    } -ErrorAction Stop
    $global:__dt_reader = (Get-Command PSReadLine\PSConsoleHostReadLine -ErrorAction Stop).ScriptBlock
    # The editor uses its host API to return control at an empty prompt.
    if (-not '__DT_RUN_CHANNEL__' -or $module.PrivateData.PSData.Prerelease) {
        $global:__dt_mode = $null
    } elseif ($module.Version -ge [version]'2.0' -and $module.Version -lt [version]'2.2') {
        $global:__dt_mode = 'cancel'
    } elseif ($module.Version -ge [version]'2.4.3') {
        $global:__dt_mode = 'accept'
    }
    if ($null -ne $global:__dt_mode) {
        $null = Register-EngineEvent PowerShell.OnIdle -Action { __dt_idle } -ErrorAction Stop
    }
    if ($global:__dt_mode -eq 'cancel') {
        $global:__dt_reader = {
            [Microsoft.PowerShell.PSConsoleReadLine]::ReadLine(
                [runspace]::DefaultRunspace, $ExecutionContext, $global:__dt_cancel.Token)
        }
    }
} catch {
    $global:__dt_mode = $null
}
if ($null -eq $global:__dt_mode) { __dt_mark 'N' }

function global:PSConsoleHostReadLine {
    $global:__dt_continuation = $false
    __dt_mark 'B'
    if ($null -eq $global:__dt_reader) {
        $line = [Console]::ReadLine()
        while ($null -ne $line -and (__dt_incomplete $line)) {
            __dt_mark 'P'
            [Console]::Write('>> ')
            $more = [Console]::ReadLine()
            if ($null -eq $more) { return $null }
            $line += "`n" + $more
        }
    } else {
        $global:__dt_reading = $true
        try {
            if ($global:__dt_mode -eq 'cancel') {
                $global:__dt_cancel = [Threading.CancellationTokenSource]::new()
            }
            $line = & $global:__dt_reader
        } finally {
            $global:__dt_reading = $false
            if ($null -ne $global:__dt_cancel) {
                $global:__dt_cancel.Dispose()
                $global:__dt_cancel = $null
            }
        }
        if ($null -ne $global:__dt_offer) {
            if ($line -ceq '' -and -not $global:__dt_continuation -and $NestedPromptLevel -eq 0) {
                return '. __dt_run'
            }
            $global:__dt_offer.Dispose()
            $global:__dt_offer = $null
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($line)) {
        if ($null -ne $global:__dt_reader -and
            $line -notmatch '\p{Cc}' -and [Text.Encoding]::UTF8.GetByteCount($line) -le 16384) {
            # Control characters can terminate or corrupt the marker.
            __dt_mark 'E' (';' + $line)
        }
        $global:__dt_running = $true
        $global:LASTEXITCODE = 0
        __dt_mark 'C'
    }
    $line
}
