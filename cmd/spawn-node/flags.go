package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// resolvePositiveDuration validates flag > env > fallback > default duration,
// failing closed on invalid, zero, or non-positive values.
func resolvePositiveDuration(flagName, flagVal string, flagSet bool, envName string, fallback time.Duration) (time.Duration, error) {
	if flagSet {
		d, err := time.ParseDuration(flagVal)
		if err != nil || d <= 0 {
			return 0, fmt.Errorf("--%s %q must be a positive duration", flagName, flagVal)
		}
		return d, nil
	}
	if envName != "" {
		if raw, ok := os.LookupEnv(envName); ok && raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil || d <= 0 {
				return 0, fmt.Errorf("%s %q must be a positive duration", envName, raw)
			}
			return d, nil
		}
	}
	return fallback, nil
}
