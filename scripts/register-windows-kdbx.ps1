# Register an installed Chain executable in the current user's Explorer Open with list.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ChainExecutable)

$ErrorActionPreference = 'Stop'
$binary = Get-Item -LiteralPath $ChainExecutable
if ($binary.PSIsContainer -or $binary.Extension -ine '.exe') { throw 'Choose the installed Chain executable.' }
$root = [Microsoft.Win32.Registry]::CurrentUser
$classes = 'Software\Classes\'
$progId = 'Chain.Kdbx.1'

function Write-RegistryValue([string]$Key, [string]$Name, $Value, [Microsoft.Win32.RegistryValueKind]$Kind) {
    $handle = $root.CreateSubKey($Key)
    try { $handle.SetValue($Name, $Value, $Kind) } finally { $handle.Dispose() }
}

Write-RegistryValue ($classes + $progId) '' 'Chain KeePass-compatible vault' String
Write-RegistryValue ($classes + $progId) 'AllowSilentDefaultTakeOver' ([byte[]]@()) None
Write-RegistryValue ($classes + $progId + '\Application') 'ApplicationName' 'Chain' String
Write-RegistryValue ($classes + $progId + '\shell\open\command') '' ('"{0}" --kdbx "%1"' -f $binary.FullName) String
Write-RegistryValue ($classes + '.kdbx\OpenWithProgids') $progId ([byte[]]@()) None
if (-not ('Chain.ShellAssociations' -as [type])) {
    Add-Type -Namespace Chain -Name ShellAssociations -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll")]
public static extern void SHChangeNotify(int eventId, uint flags, System.IntPtr first, System.IntPtr second);
'@
}
[Chain.ShellAssociations]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
Write-Output 'Chain is available under Open with for .kdbx files.'
