# Sauvegarde, étape finale : point de contrôle converti en point de référence RCT (le point de contrôle disparaît,
# ses différences sont fusionnées) ; ou supprimé si la sauvegarde a échoué. Points de référence demandés détruits.
$out = [ordered]@{ reference_point = $null; destroyed = @() }
if ($a.snapshot_id) {
  $s = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemSettingData -Filter "InstanceID='Microsoft:$($a.snapshot_id)'"
  if ($a.convert) {
    if (-not $s) { throw "point de contrôle $($a.snapshot_id) introuvable" }
    $svc = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemSnapshotService
    $before = @(Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemReferencePoint -Filter "VirtualSystemIdentifier='$($a.vm_id)'" | ForEach-Object { $_.InstanceID })
    $in = $svc.GetMethodParameters('ConvertToReferencePoint')
    $in.AffectedSnapshot = $s.__PATH
    Wait-WmiJob ($svc.InvokeMethod('ConvertToReferencePoint', $in, $null)) 'conversion en point de référence'
    $rp = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemReferencePoint -Filter "VirtualSystemIdentifier='$($a.vm_id)'" |
      Where-Object { $before -notcontains $_.InstanceID } | Select-Object -First 1
    if (-not $rp) { throw 'point de référence créé mais introuvable' }
    $out.reference_point = [ordered]@{ id = $rp.InstanceID; type = [int]$rp.ReferencePointType; consistency = [int]$rp.ConsistencyLevel;
      rct_ids = @($rp.ResilientChangeTrackingIdentifiers); disk_ids = @($rp.VirtualDiskIdentifiers) }
  } elseif ($s) {
    Get-VM -Id $a.vm_id | Get-VMSnapshot -SnapshotType Recovery -ErrorAction SilentlyContinue | Where-Object { $_.Id.ToString() -eq $a.snapshot_id } | Remove-VMSnapshot
  }
}
if ($a.destroy) {
  $rs = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemReferencePointService
  foreach ($id in @($a.destroy)) {
    $rp = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemReferencePoint -Filter "VirtualSystemIdentifier='$($a.vm_id)'" | Where-Object { $_.InstanceID -eq $id }
    if (-not $rp) { continue }
    $in = $rs.GetMethodParameters('DestroyReferencePoint')
    $in.AffectedReferencePoint = $rp.__PATH
    Wait-WmiJob ($rs.InvokeMethod('DestroyReferencePoint', $in, $null)) 'suppression du point de référence'
    $out.destroyed += $id
  }
}
$out.reference_points = @(Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemReferencePoint -Filter "VirtualSystemIdentifier='$($a.vm_id)'" | ForEach-Object { $_.InstanceID })
$out.recovery_snapshots = @(Get-VM -Id $a.vm_id | Get-VMSnapshot -SnapshotType Recovery -ErrorAction SilentlyContinue | ForEach-Object { $_.Id.ToString() })
Out-Result $out
