package main

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: ./chameleon_hash <block_size_in_mb>")
		fmt.Println("Example: ./chameleon_hash 5 (for 5MB block)")
		return
	}

	// 解析区块大小参数
	blockSizeMB, err := strconv.Atoi(os.Args[1])
	if err != nil || blockSizeMB < 1 {
		fmt.Println("Error: Block size must be between 1 and 20 MB")
		return
	}

	// blockSize := blockSizeMB // 转换为字节
	blockSize := blockSizeMB * 1024 * 1024 // 转换为字节

	// 生成测试区块数据
	fmt.Printf("Generating %d MB test block data...\n", blockSizeMB)
	blockData := generateTestBlock(blockSize)
	newblockData := generateTestBlock(blockSize)

	// 生成密钥参数
	var p, q, g, hk, tk []byte
	keygen(128, &p, &q, &g, &hk, &tk)

	// 生成随机数
	r := randgen(&q)
	s := randgen(&q)

	// 测量哈希时间
	fmt.Printf("\nHashing %d MB block with chameleon hash...\n", blockSizeMB)

	var r2, s2 []byte
	startTime := time.Now()
	var hashResult []byte
	chameleonHash(&hk, &p, &q, &g, &blockData, &r, &s, &hashResult)
	generateCollision(&hk, &tk, &p, &q, &g, &blockData, &newblockData, &r, &s, &r2, &s2)
	elapsedTime := time.Since(startTime)

	// 输出结果
	fmt.Printf("\n=== CHAMELEON HASH BENCHMARK RESULTS ===\n")
	fmt.Printf("Block size: %d MB\n", blockSizeMB)
	fmt.Printf("Hash time: %v\n", elapsedTime)
	fmt.Printf("Hash result (first 32 bytes): %x...\n", hashResult[:min(32, len(hashResult))])
	fmt.Printf("Hash speed: %.2f MB/s\n", float64(blockSizeMB)/elapsedTime.Seconds())
}

// 生成指定大小的测试数据块
func generateTestBlock(size int) []byte {
	data := make([]byte, size)

	// 用随机数据填充区块
	_, err := rand.Read(data)
	if err != nil {
		// 如果随机数生成失败，使用模式填充
		for i := range data {
			data[i] = byte(i % 256)
		}
	}

	return data
}

// 辅助函数，返回最小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func randgen(upperBoundHex *[]byte) []byte {
	upperBoundBig := new(big.Int)
	upperBoundBig, success := upperBoundBig.SetString(string(*upperBoundHex), 16)
	if !success {
		fmt.Printf("Conversion from hex: %s to bigInt failed.", upperBoundHex)
	}

	randomBig, err := rand.Int(rand.Reader, upperBoundBig)
	if err != nil {
		fmt.Printf("Generation of random bigInt in bounds [0...%v] failed.", upperBoundBig)
	}

	return []byte(fmt.Sprintf("%x", randomBig))
}

func keygen(bits int, p *[]byte, q *[]byte, g *[]byte, hk *[]byte, tk *[]byte) {
	gBig := new(big.Int)
	qBig := new(big.Int)
	hkBig := new(big.Int)
	tkBig := new(big.Int)
	oneBig := new(big.Int)
	twoBig := new(big.Int)

	oneBig.SetInt64(1)
	twoBig.SetInt64(2)

	pBig, err := rand.Prime(rand.Reader, bits)
	if err != nil {
		fmt.Printf("Generation of random prime number failed.")
	}
	qBig.Sub(pBig, oneBig)
	qBig.Div(qBig, twoBig)

	gBig, err = rand.Int(rand.Reader, pBig)
	if err != nil {
		fmt.Printf("Generation of random bigInt in bounds [0...%v] failed.", pBig)
	}

	gBig.Exp(gBig, twoBig, pBig)

	tkBig, err = rand.Int(rand.Reader, qBig)
	if err != nil {
		fmt.Printf("Generation of random bigInt in bounds [0...%v] failed.", qBig)
	}

	hkBig.Exp(gBig, tkBig, pBig)

	*p = []byte(fmt.Sprintf("%x", pBig))
	*q = []byte(fmt.Sprintf("%x", qBig))
	*g = []byte(fmt.Sprintf("%x", gBig))
	*hk = []byte(fmt.Sprintf("%x", hkBig))
	*tk = []byte(fmt.Sprintf("%x", tkBig))
}

func chameleonHash(
	hk *[]byte,
	p *[]byte,
	q *[]byte,
	g *[]byte,
	message *[]byte,
	r *[]byte,
	s *[]byte,
	hashOut *[]byte,
) {
	hkeBig := new(big.Int)
	gsBig := new(big.Int)
	tmpBig := new(big.Int)
	eBig := new(big.Int)
	pBig := new(big.Int)
	qBig := new(big.Int)
	gBig := new(big.Int)
	rBig := new(big.Int)
	sBig := new(big.Int)
	hkBig := new(big.Int)
	hBig := new(big.Int)

	pBig.SetString(string(*p), 16)
	qBig.SetString(string(*q), 16)
	gBig.SetString(string(*g), 16)
	hkBig.SetString(string(*hk), 16)
	rBig.SetString(string(*r), 16)
	sBig.SetString(string(*s), 16)

	hash := sha256.New()
	hash.Write([]byte(*message))
	hash.Write([]byte(fmt.Sprintf("%x", rBig)))

	eBig.SetBytes(hash.Sum(nil))

	hkeBig.Exp(hkBig, eBig, pBig)
	gsBig.Exp(gBig, sBig, pBig)
	tmpBig.Mul(hkeBig, gsBig)
	tmpBig.Mod(tmpBig, pBig)
	hBig.Sub(rBig, tmpBig)
	hBig.Mod(hBig, qBig)

	*hashOut = hBig.Bytes()
}

func generateCollision(
	hk *[]byte,
	tk *[]byte,
	p *[]byte,
	q *[]byte,
	g *[]byte,
	msg1 *[]byte,
	msg2 *[]byte,
	r1 *[]byte,
	s1 *[]byte,
	r2 *[]byte,
	s2 *[]byte,
) {
	hkBig := new(big.Int)
	tkBig := new(big.Int)
	pBig := new(big.Int)
	qBig := new(big.Int)
	gBig := new(big.Int)
	r1Big := new(big.Int)
	s1Big := new(big.Int)
	kBig := new(big.Int)
	hBig := new(big.Int)
	eBig := new(big.Int)
	tmpBig := new(big.Int)
	r2Big := new(big.Int)
	s2Big := new(big.Int)

	pBig.SetString(string(*p), 16)
	qBig.SetString(string(*q), 16)
	gBig.SetString(string(*g), 16)
	r1Big.SetString(string(*r1), 16)
	s1Big.SetString(string(*s1), 16)
	hkBig.SetString(string(*hk), 16)
	tkBig.SetString(string(*tk), 16)

	// Generate random k
	kBig, err := rand.Int(rand.Reader, qBig)
	if err != nil {
		fmt.Printf("Generation of random bigInt in bounds [0...%v] failed.", qBig)
	}

	// Get chameleon hash of (msg1, r1, s1)
	var hash []byte
	chameleonHash(hk, p, q, g, msg1, r1, s1, &hash)
	hBig.SetBytes(hash) // Convert the big endian encoded hash into bigInt.

	// Compute the new r1
	tmpBig.Exp(gBig, kBig, pBig)
	r2Big.Add(hBig, tmpBig)
	r2Big.Mod(r2Big, qBig)

	// Compute e'
	newHash := sha256.New()
	newHash.Write([]byte(*msg2))
	newHash.Write([]byte(fmt.Sprintf("%x", r2Big)))
	eBig.SetBytes(newHash.Sum(nil))

	// Compute s2
	tmpBig.Mul(eBig, tkBig)
	tmpBig.Mod(tmpBig, qBig)
	s2Big.Sub(kBig, tmpBig)
	s2Big.Mod(s2Big, qBig)

	*r2 = []byte(fmt.Sprintf("%x", r2Big))
	*s2 = []byte(fmt.Sprintf("%x", s2Big))
}
