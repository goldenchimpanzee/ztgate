# 처음 쓰는 사람 시험 뒤에 Windows PC 를 ztgate 가 깔린 적 없는 상태로 되돌린다 (docs/trial/scenarios.md).
#
#   powershell -ExecutionPolicy Bypass -File tools\trial\reset-pc.ps1            # 무엇을 지울지 보이기만 한다
#   powershell -ExecutionPolicy Bypass -File tools\trial\reset-pc.ps1 -Yes       # 지운다 (관리자 PowerShell)
#   ... -Yes -Policies                                                            # 관리 정책도 지운다
#
# 지우는 것: 설치된 ztgate (msiexec /x), 기기 신원과 서비스 상태(HKLM\SOFTWARE\ztgate), 콘솔 클라이언트의
# 신원(지금 사용자의 HKCU\Software\ztgate), TPM / 소프트웨어 키 ztgate-device 와 ztgate-dpop (기계 키와
# 지금 사용자의 키), 로그(%ProgramData%\ztgate), 업데이트로 받은 MSI(C:\Windows\SystemTemp\ztgate-*.msi*).
# 관리 정책(HKLM\SOFTWARE\Policies\ztgate)은 -Policies 일 때만 지운다 — 시험 PC 에 회사가 둔 정책일 수 있다.
# 서버 쪽의 기기는 tools/trial/reset_server.py 로 지운다.
param(
	[switch]$Yes,
	[switch]$Policies
)
$ErrorActionPreference = 'Stop'

$KeyNames = @('ztgate-device', 'ztgate-dpop')
$Providers = @('Microsoft Platform Crypto Provider', 'Microsoft Software Key Storage Provider')

function Find-Products {
	$roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
	foreach ($r in $roots) {
		if (-not (Test-Path $r)) { continue }
		Get-ChildItem $r | ForEach-Object {
			$p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
			if ($p -and $p.DisplayName -eq 'ztgate' -and $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') {
				[pscustomobject]@{ Code = $_.PSChildName; Version = $p.DisplayVersion }
			}
		}
	}
}

function Find-Keys {
	foreach ($prov in $Providers) {
		foreach ($name in $KeyNames) {
			foreach ($machine in $true, $false) {
				$opt = if ($machine) { [Security.Cryptography.CngKeyOpenOptions]::MachineKey } else { [Security.Cryptography.CngKeyOpenOptions]::None }
				try {
					if ([Security.Cryptography.CngKey]::Exists($name, [Security.Cryptography.CngProvider]::new($prov), $opt)) {
						[pscustomobject]@{ Name = $name; Provider = $prov; Machine = $machine; Options = $opt }
					}
				}
				catch {
					# 공급자가 없는 PC (TPM 이 없으면 Platform Crypto Provider 가 없다), 또는 권한이 없어 기계 키를 못 본다.
				}
			}
		}
	}
}

function Find-Paths {
	$p = @('HKLM:\SOFTWARE\ztgate', 'HKCU:\Software\ztgate', (Join-Path $env:ProgramData 'ztgate'))
	if ($Policies) { $p += 'HKLM:\SOFTWARE\Policies\ztgate' }
	$p | Where-Object { Test-Path $_ }
	$tmp = Join-Path $env:windir 'SystemTemp'
	if (Test-Path $tmp) {
		Get-ChildItem $tmp -Filter 'ztgate-*.msi*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
	}
}

# 찾은 것을 한 줄씩. "kept" 와 "note" 줄은 지울 것이 아니다.
function Get-Found {
	foreach ($x in Find-Products) { "installed   ztgate $($x.Version) $($x.Code)" }
	foreach ($x in Find-Keys) { "key         {0} ({1}, {2})" -f $x.Name, $x.Provider, $(if ($x.Machine) { 'machine' } else { 'this user' }) }
	foreach ($x in Find-Paths) { "path        $x" }
	if (-not $Policies -and (Test-Path 'HKLM:\SOFTWARE\Policies\ztgate')) {
		'kept        HKLM:\SOFTWARE\Policies\ztgate (give -Policies to remove it)'
	}
	if (-not $script:admin) {
		'note        machine keys (ztgate-device) are visible only to an administrator'
	}
}

function Show-Found {
	$lines = @(Get-Found)
	$lines | ForEach-Object { Write-Output $_ }
	$script:count = @($lines | Where-Object { $_ -notmatch '^(kept|note) ' }).Count
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$script:admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Show-Found
if ($script:count -eq 0) {
	Write-Output 'reset-pc: nothing left'
	exit 0
}
if (-not $Yes) {
	Write-Output "reset-pc: $($script:count) item(s); run again with -Yes as administrator to remove them"
	exit 0
}
if (-not $script:admin) { throw 'run as administrator to remove' }

foreach ($x in Find-Products) {
	$log = Join-Path $env:TEMP "ztgate-reset-$($x.Code).log"
	$p = Start-Process msiexec.exe -ArgumentList '/x', $x.Code, '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
	# 0 성공, 3010 다시 시작하면 끝난다, 1605 이미 없다.
	if ($p.ExitCode -notin 0, 3010, 1605) { throw "msiexec /x $($x.Code) failed ($($p.ExitCode)); see $log" }
	Write-Output "removed     ztgate $($x.Version) (msiexec $($p.ExitCode))"
}
foreach ($x in Find-Keys) {
	[Security.Cryptography.CngKey]::Open($x.Name, [Security.Cryptography.CngProvider]::new($x.Provider), $x.Options).Delete()
	Write-Output "removed     key $($x.Name) ($($x.Provider))"
}
foreach ($x in Find-Paths) {
	Remove-Item -Recurse -Force $x
	Write-Output "removed     $x"
}

Show-Found
if ($script:count -ne 0) { throw 'reset-pc: something is still left (see above)' }
Write-Output 'reset-pc: nothing left'
