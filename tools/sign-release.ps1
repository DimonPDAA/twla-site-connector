param([Parameter(Mandatory)][ValidatePattern('^v\d+\.\d+\.\d+$')][string]$Tag)
$ErrorActionPreference = 'Stop'
$keyFile = Join-Path $env:LOCALAPPDATA 'SiteConnector/release-key.dpapi'
$seed = [Security.Cryptography.ProtectedData]::Unprotect(
    [IO.File]::ReadAllBytes($keyFile), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser
)
try {
    $ext = Join-Path (Split-Path (Get-Command php).Source) ext
    $argsPhp = @()
    if ((php -m) -notcontains 'sodium') {
        $argsPhp = @('-d', "extension_dir=$ext", '-d', 'extension=sodium')
    }
    [Convert]::ToBase64String($seed) | php @argsPhp "$PSScriptRoot/build-release.php" $Tag
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed' }
} finally {
    [Array]::Clear($seed, 0, $seed.Length)
}
