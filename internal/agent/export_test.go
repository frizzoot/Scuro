package agent

// cryptParams is cryptParamsAt for a disk that starts at sector zero.
func cryptParams(key []byte, devMajor, devMinor uint32, sectors uint64) ([]byte, error) {
	return cryptParamsAt(key, devMajor, devMinor, 0, sectors)
}
