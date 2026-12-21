# Makes the small boot ISO of one lab machine: autounattend.xml plus a copy of Setup\.
# Windows PowerShell 5.1, no administrator needed.
#   .\New-LabBootIso.ps1 -Machine WEB01 -Out G:\Vms\NemesIIs_Lab\Build\WEB01-boot.iso
param([Parameter(Mandatory)][ValidateSet('WEB01', 'FILE01')][string]$Machine, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$unattend = Join-Path $PSScriptRoot ("Unattend\autounattend-{0}.xml" -f $Machine.ToLower())
if (-not (Test-Path -LiteralPath $unattend)) { throw "Missing $unattend" }

# Every lab file stays under G:\Vms\NemesIIs_Lab (the antivirus exclusion).
# The folder's inherited ACL has a DENY entry for "NULL SID" that IMAPI2FS
# cannot read through, so the staging folder gets its own clean ACL.
$labRoot = Split-Path $PSScriptRoot -Parent
$tmp = Join-Path $labRoot ('.tmp\' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$setup = Join-Path $tmp 'Setup'
New-Item $setup -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'Setup\*') $setup -Recurse -Force
Copy-Item (Join-Path $PSScriptRoot 'Lab.config.psd1') $setup -Force   # the install script needs the FILE01 password
Copy-Item $unattend (Join-Path $tmp 'autounattend.xml')
# The files came from the WSL side of G: and carry an inherited DENY entry for
# "NULL SID" that IMAPI2FS cannot read through. Give the staging folder its own ACL.
& icacls.exe $tmp /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null

$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3          # ISO9660 and Joliet
$fsi.VolumeName = "$Machine-BOOT"
$fsi.Root.AddTree($tmp, $false)
$result = $fsi.CreateResultImage()
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class IsoCopy {
    public static void Copy(object streamObject, string path) {
        IStream s = (IStream)streamObject;
        using (FileStream f = File.Create(path)) {
            byte[] buf = new byte[8192];
            IntPtr readPtr = Marshal.AllocHGlobal(sizeof(int));
            try {
                int read;
                do {
                    s.Read(buf, buf.Length, readPtr);
                    read = Marshal.ReadInt32(readPtr);
                    if (read > 0) { f.Write(buf, 0, read); }
                } while (read > 0);
            } finally { Marshal.FreeHGlobal(readPtr); }
        }
    }
}
'@
[IsoCopy]::Copy($result.ImageStream, $Out)

for ($i = 0; $i -lt 10; $i++) { try { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction Stop; break } catch { Start-Sleep 2 } }
if (Test-Path -LiteralPath $tmp) { Write-Warning "Could not delete the staging folder $tmp (a program still holds a file). Delete it later." }
"Wrote $Out ($([math]::Round((Get-Item -LiteralPath $Out).Length / 1MB, 1)) MB)"
