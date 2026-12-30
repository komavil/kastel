# Restauration en échec : VM et dossier créés par kastel retirés (seulement le dossier créé par cette restauration).
$out = [ordered]@{ removed_vm = $false; removed_dir = $false }
if ($a.name) {
  $vm = Get-VM -Name $a.name -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$($a.dir)*" -or $_.Path -eq (Split-Path -Parent $a.dir) }
  if ($vm) { Stop-VM -VM $vm -TurnOff -Force -ErrorAction SilentlyContinue; Remove-VM -VM $vm -Force; $out.removed_vm = $true }
}
if ($a.dir -and (Test-Path -LiteralPath $a.dir) -and (Test-Path -LiteralPath (Join-Path $a.dir '.kastel-restauration'))) {
  Remove-Item -LiteralPath $a.dir -Recurse -Force; $out.removed_dir = $true
}
Out-Result $out
