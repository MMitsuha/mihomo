//go:build !with_low_memory && !386 && !amd64 && !arm64 && !arm64be && !mipsle && !mips

package executor

const concurrentCount = 5
