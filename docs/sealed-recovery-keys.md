# Crash dump protection for sealed recovery keys

Before decrypting, the app reads the `CrashDumpEnabled` DWORD under `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl`. It accepts none (0), kernel (2), small (3) and automatic (7). Complete and active dumps both use 1 and can include user-mode memory. Windows applies changes at restart. The app requires the CrashControl last-write time to be more than 120 seconds before the last-write time of `HKLM\HARDWARE\DESCRIPTION`, which Windows builds at boot. A missing, unreadable or invalid setting or timestamp refuses the key. [Microsoft's memory dump options](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/memory-dump-file-options)

The app totals the absolute clock steps in Kernel-General event 1 records from this boot and adds the absolute difference between elapsed wall time and Windows uptime. It refuses the key when this total exceeds 120 seconds or when the System log cannot establish the boot boundary and clock history. Slew below the step log's resolution is an accepted residual.

After the system check passes, the app acquires its verified LocalDumps exclusion. A refusal at either step leaves the ciphertext untouched. The dashboard receives a generic crash dump refusal and the app writes the settings detail to the local `%TEMP%\DiagnosticTool-sealed-unlock-<pid>.log`.

The app holds the exclusion while it zeroes the decrypted buffer and retains a share with the parsed key until its digits are zeroed. The protection covers ordinary configuration changes and clock corrections. An administrator can read app memory directly. Deliberate backdating, clearing the event log, and changing crash dump settings while a key is open are outside this protection.
