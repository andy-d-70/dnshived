package main

import "dnshived/internal/agent"

// confirmedDrift returns the findings seen on two readings in a row: a scope that just changed looks wrong once.
func confirmedDrift(now, before map[string]agent.PlaneHealth) map[string]agent.PlaneHealth {
	out := make(map[string]agent.PlaneHealth, len(now))
	for key, f := range now {
		if _, ok := before[key]; ok {
			out[key] = f
		}
	}
	return out
}
