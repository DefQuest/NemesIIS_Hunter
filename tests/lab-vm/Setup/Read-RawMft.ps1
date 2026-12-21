# Copies the raw $MFT of C: to C:\Lab\collect\$MFT, as administrator.
# There is no RawCopy on this computer, so this reads the volume itself.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RawMft {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint create, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, uint inSize, byte[] outBuf, uint outSize, out uint ret, IntPtr overlapped);
}
'@
$handle = [RawMft]::CreateFile('\\.\C:', [uint32]2147483648, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($handle.IsInvalid) { throw "Cannot open \\.\C: (administrator needed): $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
$buf = New-Object byte[] 512
$ret = 0
if (-not [RawMft]::DeviceIoControl($handle, 0x00090064, [IntPtr]::Zero, 0, $buf, $buf.Length, [ref]$ret, [IntPtr]::Zero)) {
    throw "FSCTL_GET_NTFS_VOLUME_DATA failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
# NTFS_VOLUME_DATA_BUFFER: BytesPerCluster at 44, MftValidDataLength at 56, MftStartLcn at 64.
$bpc = [BitConverter]::ToUInt32($buf, 44)
$mftLen = [BitConverter]::ToInt64($buf, 56)
$mftLcn = [BitConverter]::ToInt64($buf, 64)
"BytesPerCluster=$bpc MftValidDataLength=$mftLen MftStartLcn=$mftLcn"
if ($bpc -lt 512 -or $mftLen -le 0 -or $mftLcn -le 0) { throw "The volume numbers look wrong: $bpc $mftLen $mftLcn" }

$dir = 'C:\Lab\collect'
New-Item $dir -ItemType Directory -Force | Out-Null
$fs = New-Object System.IO.FileStream($handle, [System.IO.FileAccess]::Read)
try {
    [void]$fs.Seek($mftLcn * $bpc, 'Begin')
    $out = [IO.File]::Create((Join-Path $dir '$MFT'))
    try {
        $left = $mftLen; $chunk = New-Object byte[] (4MB)
        while ($left -gt 0) {
            $want = [int][Math]::Min($chunk.Length, $left)
            $got = $fs.Read($chunk, 0, $want)
            if ($got -le 0) { throw "The volume ended after $($mftLen - $left) bytes" }
            $out.Write($chunk, 0, $got); $left -= $got
        }
    } finally { $out.Dispose() }
} finally { $fs.Dispose() }
$sig = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $dir '$MFT'))[0..3])
"Written $(Join-Path $dir '$MFT'), signature $sig"
# $J is not collected: known gap. $MFT alone still shows created and deleted files.
