# Suppression d'une VM créée par kastel (test de restaurabilité) : refusée si la note ne porte pas la marque kastel.
$vm = Get-VM -Id $a.vm_id -ErrorAction SilentlyContinue
if (-not $vm) { Out-Result ([ordered]@{ removed = $false; absent = $true }); return }
if ([string]$vm.Notes -notmatch [regex]::Escape($a.marker)) { throw "la VM $($vm.Name) n'a pas été créée par kastel : suppression refusée" }
$files = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object { $_.Path })
$dir = $vm.Path
if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
if ($vm.IsClustered) { Get-ClusterGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $vm.Name } | Remove-ClusterGroup -RemoveResources -Force }
Remove-VM -VM $vm -Force
foreach ($f in $files) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
$own = Join-Path $dir $vm.Name
foreach ($d in @($own, $dir)) {
  if ((Test-Path -LiteralPath (Join-Path $d '.kastel-restauration'))) { Remove-Item -LiteralPath $d -Recurse -Force }
}
Out-Result ([ordered]@{ removed = $true; files = $files })
