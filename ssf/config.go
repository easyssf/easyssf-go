package ssf

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// What the configurations of a receiver and of a transmitter bind their values with.

// Duration is a time.Duration that binds from "30s" / "24h" strings in JSON, YAML and
// mapstructure (through encoding.TextUnmarshaler).
type Duration time.Duration

// Std is the time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// String formats like time.Duration.
func (d Duration) String() string { return time.Duration(d).String() }

// UnmarshalText parses "30s", "5m", "24h".
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(strings.TrimSpace(string(text)))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// MarshalText formats like time.Duration.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// ByteSize is a number of bytes that binds from "4MB" / "512KB" strings, as Spring's DataSize
// does: the units B, KB, MB, GB and TB are binary multiples, a plain number is bytes. It binds
// in JSON, YAML and mapstructure (through encoding.TextUnmarshaler), a JSON number as well.
type ByteSize int64

// Bytes is the size in bytes.
func (b ByteSize) Bytes() int64 { return int64(b) }

// String formats in the largest unit the size is a whole multiple of: "4MB", "1536KB", "10B".
func (b ByteSize) String() string {
	units := []string{"TB", "GB", "MB", "KB"}
	for i, unit := range units {
		multiple := int64(1) << (10 * (len(units) - i))
		if b != 0 && int64(b)%multiple == 0 {
			return strconv.FormatInt(int64(b)/multiple, 10) + unit
		}
	}
	return strconv.FormatInt(int64(b), 10) + "B"
}

// UnmarshalText parses "4MB", "512KB", "1048576B" or "1048576"; the unit is case-insensitive.
func (b *ByteSize) UnmarshalText(text []byte) error {
	value := strings.ToUpper(strings.TrimSpace(string(text)))
	number, shift := value, 0
	for i, unit := range []string{"TB", "GB", "MB", "KB", "B"} {
		if strings.HasSuffix(value, unit) {
			number, shift = strings.TrimSpace(strings.TrimSuffix(value, unit)), 10*(4-i)
			break
		}
	}
	parsed, err := strconv.ParseInt(number, 10, 64)
	if err != nil || parsed < 0 || parsed > math.MaxInt64>>shift {
		return fmt.Errorf("not a data size such as \"4MB\": %q", string(text))
	}
	*b = ByteSize(parsed << shift)
	return nil
}

// UnmarshalJSON takes a string such as "4MB" or a number of bytes.
func (b *ByteSize) UnmarshalJSON(data []byte) error {
	if text, err := strconv.Unquote(string(data)); err == nil {
		return b.UnmarshalText([]byte(text))
	}
	return b.UnmarshalText(data)
}

// MarshalText formats like String.
func (b ByteSize) MarshalText() ([]byte, error) { return []byte(b.String()), nil }
