package doctor

import (
	"fmt"
	"time"
)

// Persistent sessions finding IDs. Stable; listed in docs/SECURITY-DOCTOR.md.
const (
	DoctorPersistentLifetimeLong = "persistent.lifetime_long"
	DoctorPersistentIdleMissing  = "persistent.idle_missing"
)

// Recommended ceilings for remembered devices. Longer values are allowed but reported.
const (
	persistentAbsoluteCeiling = 90 * 24 * time.Hour
	persistentIdleCeiling     = 30 * 24 * time.Hour
)

func persistentFindingIDs() []string {
	return []string{DoctorPersistentLifetimeLong, DoctorPersistentIdleMissing}
}

func checkPersistentSessions(in Input) []Finding {
	if !in.PersistentEnabled {
		return nil
	}
	var out []Finding
	if in.PersistentAbsolute > persistentAbsoluteCeiling || in.PersistentIdle > persistentIdleCeiling {
		out = append(out, fnd(DoctorPersistentLifetimeLong, SeverityMedium,
			"Remembered devices live very long",
			fmt.Sprintf("PersistentSessions idle timeout is %s and absolute lifetime %s.", in.PersistentIdle, in.PersistentAbsolute),
			"Keep IdleTimeout at 30 days or less and AbsoluteLifetime at 90 days or less, or shorten them per user with Limits."))
	}
	if in.PersistentIdle <= 0 || in.PersistentIdle >= in.PersistentAbsolute || (in.SessionTTL > 0 && in.PersistentIdle <= in.SessionTTL) {
		out = append(out, fnd(DoctorPersistentIdleMissing, SeverityMedium,
			"Remembered devices have no effective idle limit",
			"A stolen remember cookie that is never used stays valid until the absolute lifetime ends.",
			"Set PersistentSessions.IdleTimeout shorter than AbsoluteLifetime and longer than SessionTTL, since only refreshes extend it."))
	}
	return out
}
