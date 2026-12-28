package model

import (
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var modelSpendDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]{1,2})?$`)

// ParseReportedUSD validates an exact nonnegative gateway-reported decimal.
// This neither estimates spend nor interprets a missing value as zero.
func ParseReportedUSD(s string) (*big.Rat, bool) {
	if len(s) == 0 || len(s) > 64 || !modelSpendDecimal.MatchString(s) {
		return nil, false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exponent, e := strconv.Atoi(s[i+1:])
		if e != nil || exponent < -18 || exponent > 18 {
			return nil, false
		}
	}
	value, ok := new(big.Rat).SetString(s)
	if !ok || value.Sign() < 0 || value.Cmp(big.NewRat(1_000_000_000, 1)) > 0 {
		return nil, false
	}
	return value, true
}
