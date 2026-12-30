# Sauvegarde, étape 1 : point de contrôle de récupération (type 32768, celui que convertit ConvertToReferencePoint),
# cohérent avec les applications (VSS dans l'invité, comme un point de contrôle de production) ou, à défaut et si
# autorisé, cohérent après plantage. Renvoie la configuration de la VM et les disques figés du point.
$vm = Get-VM -Id $a.vm_id
$wvm = Get-WmiObject -Namespace $ns -Class Msvm_ComputerSystem -Filter "Name='$($a.vm_id)'"
$svc = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemSnapshotService
# points de contrôle laissés par une sauvegarde kastel interrompue (nommés « kastel-… » à leur création)
Get-VMSnapshot -VM $vm -SnapshotType Recovery -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'kastel-*' } |
  Remove-VMSnapshot -ErrorAction SilentlyContinue
$before = @(Get-VMSnapshot -VM $vm -SnapshotType Recovery -ErrorAction SilentlyContinue | ForEach-Object { $_.Id.ToString() })
function New-Recovery([int]$level) {
  $cls = [wmiclass]"\\.\$($ns):Msvm_VirtualSystemSnapshotSettingData"
  $s = $cls.CreateInstance()
  $s.ConsistencyLevel = [byte]$level
  $s.IgnoreNonSnapshottableDisks = $true
  $in = $svc.GetMethodParameters('CreateSnapshot')
  $in.AffectedSystem = $wvm.__PATH
  $in.SnapshotSettings = $s.GetText(2)
  $in.SnapshotType = [uint16]32768
  $out = $svc.InvokeMethod('CreateSnapshot', $in, $null)
  Wait-WmiJob $out 'point de contrôle de récupération'
}
$level = $(if ($a.consistency -eq 'crash') { 2 } else { 1 })
$warning = $null
try { New-Recovery $level }
catch {
  if ($level -eq 1 -and $a.allow_crash) { $warning = $_.Exception.Message; $level = 2; New-Recovery 2 } else { throw }
}
# le point de contrôle apparaît dans la liste un peu après la fin du travail WMI
$snap = $null
for ($i = 0; $i -lt 60 -and -not $snap; $i++) {
  $snap = Get-VMSnapshot -VM $vm -SnapshotType Recovery -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id.ToString() } |
    Sort-Object CreationTime | Select-Object -Last 1
  if (-not $snap) { Start-Sleep -Milliseconds 500 }
}
if (-not $snap) { throw 'point de contrôle de récupération créé mais introuvable' }
Rename-VMSnapshot -VMSnapshot $snap -NewName ('kastel-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')) -ErrorAction SilentlyContinue
$disks = @(Get-VMHardDiskDrive -VMSnapshot $snap | ForEach-Object {
  [ordered]@{ controller_type = [string]$_.ControllerType; controller_number = $_.ControllerNumber;
    controller_location = $_.ControllerLocation; path = $_.Path; id = $_.Id } })
Out-Result ([ordered]@{ snapshot_id = $snap.Id.ToString(); created = $snap.CreationTime.ToUniversalTime().ToString('o');
  level = $level; warning = $warning; state = [string]$vm.State; vm = (Get-KVm $vm); disks = $disks })
