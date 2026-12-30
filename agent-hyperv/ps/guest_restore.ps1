# Restauration de fichiers dans une VM Windows par PowerShell Direct (VMBus, sans réseau) : archive copiée dans
# l'invité, puis extraite par le script de kastel (droits NTFS, dates, modes garder / écraser / ignorer).
$vm = Get-VM -Id $a.vm_id
if ($vm.State -ne 'Running') { throw "la VM $($vm.Name) n'est pas démarrée" }
$pw = ConvertTo-SecureString $env:KASTEL_GUEST_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($a.user, $pw)
$s = New-PSSession -VMId $vm.VMId -Credential $cred
try {
  $remote = 'C:\Windows\Temp\kastel-' + $a.session + '.zip'
  Copy-Item -ToSession $s -LiteralPath $a.zip -Destination $remote -Force
  Invoke-Command -Session $s -ScriptBlock ([scriptblock]::Create($a.script)) -ArgumentList $remote, $a.mode, $a.suffix, $a.dest
  $err = Invoke-Command -Session $s -ScriptBlock { param($p) if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Raw; Remove-Item -LiteralPath $p -Force } } -ArgumentList ($remote + '.err')
  Invoke-Command -Session $s -ScriptBlock { param($p) Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } -ArgumentList $remote
  if ($err) { throw "extraction dans l'invité : $err" }
} finally { Remove-PSSession $s }
Out-Result ([ordered]@{ ok = $true; vm = $vm.Name })
