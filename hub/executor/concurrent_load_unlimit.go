//go:build !with_low_memory && (386 || amd64 || arm64 || arm64be)

package executor

import "math"

const concurrentCount = math.MaxInt
