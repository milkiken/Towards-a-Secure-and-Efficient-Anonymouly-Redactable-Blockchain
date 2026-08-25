package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/fentec-project/gofe/abe"
)

// ChamHash 变色龙哈希结构体
type ChamHash struct{}

// HashResult 哈希结果
type HashResult struct {
	H      *big.Int
	R      *big.Int
	N1     *big.Int
	E      *big.Int
	P1     *big.Int // 存储临时陷门
	Q1     *big.Int // 存储临时陷门
	Cipher *Ciphertext
}

// Ciphertext 密文结构
type Ciphertext struct {
	RKC *abe.MAABECipher
	EC  []byte
}

// KeyPair 密钥对
type KeyPair struct {
	PK *PublicKey
	SK *SecretKey
}

// PublicKey 公钥
type PublicKey struct {
	N        *big.Int
	PhiN     *big.Int
	SecParam int
}

// SecretKey 私钥
type SecretKey struct {
	P *big.Int
	Q *big.Int
}

// NewChamHash 创建新的变色龙哈希实例
func NewChamHash() *ChamHash {
	return &ChamHash{}
}

// Keygen 生成密钥对
func (ch *ChamHash) Keygen(secParam int) (*KeyPair, error) {
	var p, q *big.Int
	var err error

	for {
		p, err = rand.Prime(rand.Reader, secParam/2)
		if err != nil {
			return nil, err
		}

		q, err = rand.Prime(rand.Reader, secParam/2)
		if err != nil {
			return nil, err
		}

		if p.Cmp(q) != 0 {
			break
		}
	}

	N := new(big.Int).Mul(p, q)
	phiN := new(big.Int).Sub(N, new(big.Int).Add(p, q))
	phiN.Add(phiN, big.NewInt(1))

	pk := &PublicKey{
		N:        N,
		PhiN:     phiN,
		SecParam: secParam,
	}

	sk := &SecretKey{
		P: p,
		Q: q,
	}

	return &KeyPair{PK: pk, SK: sk}, nil
}

// Hash 生成变色龙哈希
func (ch *ChamHash) Hash(pk *PublicKey, message []byte) (*HashResult, error) {
	// 生成临时陷门 p1, q1
	var p1, q1 *big.Int
	var err error

	for {
		p1, err = rand.Prime(rand.Reader, 256) // 使用固定长度
		if err != nil {
			return nil, err
		}

		q1, err = rand.Prime(rand.Reader, 256)
		if err != nil {
			return nil, err
		}

		if p1.Cmp(q1) != 0 {
			// 检查是否与N互质
			N1 := new(big.Int).Mul(p1, q1)
			gcd := new(big.Int).GCD(nil, nil, N1, pk.N)
			if gcd.Cmp(big.NewInt(1)) == 0 {
				break
			}
		}
	}

	N1 := new(big.Int).Mul(p1, q1)
	phiN1 := new(big.Int).Sub(N1, new(big.Int).Add(p1, q1))
	phiN1.Add(phiN1, big.NewInt(1))

	// 计算 φ(N*N1)
	phiNN1 := new(big.Int).Mul(pk.PhiN, phiN1)

	// 选择 e，使得 gcd(e, φ(NN1)) = 1
	var e *big.Int
	for {
		e, err = rand.Int(rand.Reader, phiNN1)
		if err != nil {
			return nil, err
		}

		if e.Cmp(big.NewInt(0)) == 0 {
			continue
		}

		gcd := new(big.Int).GCD(nil, nil, e, phiNN1)
		if gcd.Cmp(big.NewInt(1)) == 0 {
			break
		}
	}

	// 生成随机数 r
	NN1 := new(big.Int).Mul(pk.N, N1)
	r, err := rand.Int(rand.Reader, NN1)
	if err != nil {
		return nil, err
	}

	// 计算哈希值
	hash := sha256.Sum256(message)
	M := new(big.Int).SetBytes(hash[:])

	// 计算 h = hash(M) * r^e mod (N*N1)
	rExpE := new(big.Int).Exp(r, e, NN1)
	h := new(big.Int).Mul(M, rExpE)
	h.Mod(h, NN1)

	return &HashResult{
		H:  h,
		R:  r,
		N1: N1,
		E:  e,
		P1: p1,
		Q1: q1,
	}, nil
}

// HashCheck 验证哈希
func (ch *ChamHash) HashCheck(pk *PublicKey, message []byte, hr *HashResult) bool {
	hash := sha256.Sum256(message)
	M := new(big.Int).SetBytes(hash[:])

	NN1 := new(big.Int).Mul(pk.N, hr.N1)
	rExpE := new(big.Int).Exp(hr.R, hr.E, NN1)
	h1 := new(big.Int).Mul(M, rExpE)
	h1.Mod(h1, NN1)

	return h1.Cmp(hr.H) == 0
}

// Collision 生成碰撞
func (ch *ChamHash) Collision(pk *PublicKey, oldMsg, newMsg []byte, hr *HashResult) (*big.Int, error) {
	// 计算 φ(N1)
	phiN1 := new(big.Int).Sub(hr.N1, new(big.Int).Add(hr.P1, hr.Q1))
	phiN1.Add(phiN1, big.NewInt(1))

	// 计算 φ(N*N1)
	phiNN1 := new(big.Int).Mul(pk.PhiN, phiN1)

	// 计算 d = e^{-1} mod φ(NN1)
	d := new(big.Int).ModInverse(hr.E, phiNN1)
	if d == nil {
		return nil, fmt.Errorf("无法计算模逆元")
	}

	// 计算新旧消息的哈希
	oldHash := sha256.Sum256(oldMsg)
	oldM := new(big.Int).SetBytes(oldHash[:])

	newHash := sha256.Sum256(newMsg)
	newM := new(big.Int).SetBytes(newHash[:])

	NN1 := new(big.Int).Mul(pk.N, hr.N1)

	// 验证原哈希是否正确
	rExpE := new(big.Int).Exp(hr.R, hr.E, NN1)
	calculatedH := new(big.Int).Mul(oldM, rExpE)
	calculatedH.Mod(calculatedH, NN1)

	if calculatedH.Cmp(hr.H) != 0 {
		return nil, fmt.Errorf("原哈希验证失败")
	}

	// 计算 r1 = (h * newM^{-1})^d mod (N*N1)
	newMInv := new(big.Int).ModInverse(newM, NN1)
	if newMInv == nil {
		return nil, fmt.Errorf("无法计算新消息的模逆元")
	}

	temp := new(big.Int).Mul(hr.H, newMInv)
	temp.Mod(temp, NN1)
	r1 := new(big.Int).Exp(temp, d, NN1)

	// 验证新哈希
	newRExpE := new(big.Int).Exp(r1, hr.E, NN1)
	newCalculatedH := new(big.Int).Mul(newM, newRExpE)
	newCalculatedH.Mod(newCalculatedH, NN1)

	if newCalculatedH.Cmp(hr.H) != 0 {
		return nil, fmt.Errorf("新哈希验证失败")
	}

	return r1, nil
}

// MAPCH 主结构
type MAPCH struct {
	MAABE       *abe.MAABE
	ChamHash    *ChamHash
	PublicKeys  map[string]*abe.MAABEPubKey
	Authorities map[string]*abe.MAABEAuth
	KeyPair     *KeyPair
}

// NewMAPCH 创建新的MAPCH实例
func NewMAPCH() *MAPCH {
	return &MAPCH{
		MAABE:       abe.NewMAABE(),
		ChamHash:    NewChamHash(),
		PublicKeys:  make(map[string]*abe.MAABEPubKey),
		Authorities: make(map[string]*abe.MAABEAuth),
	}
}

// Setup 初始化系统
func (m *MAPCH) Setup(secParam int) error {
	keyPair, err := m.ChamHash.Keygen(secParam)
	if err != nil {
		return err
	}
	m.KeyPair = keyPair
	return nil
}

// AddAuthority 添加授权机构
func (m *MAPCH) AddAuthority(authName string, attributes []string) error {
	auth, err := m.MAABE.NewMAABEAuth(authName, attributes)
	if err != nil {
		return err
	}
	m.PublicKeys[authName] = auth.PubKeys()
	m.Authorities[authName] = auth
	return nil
}

// GenerateUserKeys 生成用户密钥
func (m *MAPCH) GenerateUserKeys(gid string, authAttributes map[string][]string) ([]*abe.MAABEKey, error) {
	var allKeys []*abe.MAABEKey

	for authName, attributes := range authAttributes {
		auth, exists := m.Authorities[authName]
		if !exists {
			return nil, fmt.Errorf("授权机构 %s 不存在", authName)
		}

		keys, err := auth.GenerateAttribKeys(gid, attributes)
		if err != nil {
			return nil, err
		}
		allKeys = append(allKeys, keys...)
	}

	return allKeys, nil
}

// HashWithPolicy 带策略的哈希
func (m *MAPCH) HashWithPolicy(message, policy string) (*HashResult, error) {
	// 生成变色龙哈希
	hr, err := m.ChamHash.Hash(m.KeyPair.PK, []byte(message))
	if err != nil {
		return nil, err
	}

	// 转换策略为MSP
	msp, err := abe.BooleanToMSP(policy, false)
	if err != nil {
		return nil, err
	}

	// 收集所有公钥
	var pks []*abe.MAABEPubKey
	for _, pk := range m.PublicKeys {
		pks = append(pks, pk)
	}

	// 加密临时陷门
	etd := fmt.Sprintf("%s|%s", hr.P1.String(), hr.Q1.String())
	ct, err := m.MAABE.Encrypt(etd, msp, pks)
	if err != nil {
		return nil, err
	}

	hr.Cipher = &Ciphertext{
		RKC: ct,
		EC:  []byte(etd), // 简化实现
	}

	return hr, nil
}

// VerifyHash 验证哈希
func (m *MAPCH) VerifyHash(message string, hr *HashResult) bool {
	return m.ChamHash.HashCheck(m.KeyPair.PK, []byte(message), hr)
}

// GenerateCollision 生成碰撞
func (m *MAPCH) GenerateCollision(oldMsg, newMsg string, hr *HashResult, userKeys []*abe.MAABEKey) (*HashResult, error) {
	// 解密MAABE密文获取临时陷门
	etd, err := m.MAABE.Decrypt(hr.Cipher.RKC, userKeys)
	if err != nil {
		return nil, fmt.Errorf("MAABE解密失败: %v", err)
	}

	// 解析临时陷门
	parts := strings.Split(etd, "|")
	if len(parts) != 2 {
		return nil, fmt.Errorf("无效的临时陷门格式: %s", etd)
	}

	p1, success := new(big.Int).SetString(parts[0], 10)
	if !success {
		return nil, fmt.Errorf("解析p1失败")
	}

	q1, success := new(big.Int).SetString(parts[1], 10)
	if !success {
		return nil, fmt.Errorf("解析q1失败")
	}

	// 设置临时陷门
	hr.P1 = p1
	hr.Q1 = q1

	// 生成碰撞
	r1, err := m.ChamHash.Collision(m.KeyPair.PK, []byte(oldMsg), []byte(newMsg), hr)
	if err != nil {
		return nil, fmt.Errorf("碰撞生成失败: %v", err)
	}

	// 创建新的哈希结果
	newHr := &HashResult{
		H:      hr.H,
		R:      r1,
		N1:     hr.N1,
		E:      hr.E,
		P1:     hr.P1,
		Q1:     hr.Q1,
		Cipher: hr.Cipher,
	}

	return newHr, nil
}

type BenchmarkResult struct {
	AttrCount   int     `json:"attr_count"`
	EncryptTime float64 `json:"encrypt_time_ms"`
	DecryptTime float64 `json:"decrypt_time_ms"`
	TotalTime   float64 `json:"total_time_ms"`
	Success     bool    `json:"success"`
}

// testHashOnly 单独测试 Setup、添加机构、调用 HashWithPolicy，
// 并将临时陷门 p1,q1 保存到指定目录，同时测量各阶段耗时
func testHashOnly(attrCount int, saveDir string) {
	totalStart := time.Now()

	// 准备属性和策略（与原有基准测试保持一致）
	policy := ""
	attributes1 := []string{}
	attributes2 := []string{}
	for i := 1; i < attrCount/2; i++ {
		a1 := fmt.Sprintf("university:exam%02d", i)
		a2 := fmt.Sprintf("auth2:exam%02d", i)
		attributes1 = append(attributes1, a1)
		attributes2 = append(attributes2, a2)
		if i == 1 {
			policy = fmt.Sprintf("(%s AND %s)", a1, a2)
		} else {
			policy = fmt.Sprintf("(%s OR (%s AND %s))", policy, a1, a2)
		}
	}

	// 1. Setup
	mapch := NewMAPCH()
	if err := mapch.Setup(2048); err != nil {
		fmt.Printf("Setup 失败: %v\n", err)
		return
	}

	// 2. 添加授权机构
	if err := mapch.AddAuthority("university", attributes1); err != nil {
		fmt.Printf("添加 university 失败: %v\n", err)
		return
	}
	if err := mapch.AddAuthority("auth2", attributes2); err != nil {
		fmt.Printf("添加 auth2 失败: %v\n", err)
		return
	}

	// 3. 生成用户密钥
	authAttributes := map[string][]string{
		"university": attributes1,
		"auth2":      attributes2,
	}
	_, err := mapch.GenerateUserKeys("user1", authAttributes)
	if err != nil {
		fmt.Printf("用户密钥生成失败: %v\n", err)
		return
	}

	// 4. HashWithPolicy
	msg := "Hello, this is a test message for trapdoor storage."
	hr, err := mapch.HashWithPolicy(msg, policy)
	if err != nil {
		fmt.Printf("HashWithPolicy 失败: %v\n", err)
		return
	}

	// 构造要保存的数据（包含临时陷门 p1, q1 等）
	type TrapdoorData struct {
		P1 string `json:"p1"`
		Q1 string `json:"q1"`
		R  string `json:"r"`
		N1 string `json:"n1"`
		E  string `json:"e"`
		H  string `json:"h"`
	}

	data := TrapdoorData{
		P1: hr.P1.String(),
		Q1: hr.Q1.String(),
		R:  hr.R.String(),
		N1: hr.N1.String(),
		E:  hr.E.String(),
		H:  hr.H.String(),
	}

	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		fmt.Printf("序列化 JSON 失败: %v\n", err)
		return
	}

	// 确保目录存在（WSL 下 D 盘路径）
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		fmt.Printf("创建目录失败: %v\n", err)
		return
	}

	filename := fmt.Sprintf("%s/trapdoor_%d.json", saveDir, attrCount)
	if err := os.WriteFile(filename, jsonData, 0644); err != nil {
		fmt.Printf("写入文件失败: %v\n", err)
		return
	}
	totalTime := time.Since(totalStart).Seconds() * 1000
	fmt.Printf("总耗时: %.2f ms\n", totalTime)
}

// testHashWithMsgSize 测试不同消息大小对 HashWithPolicy 耗时的影响
// attrCount: 属性数量，msgSizeBytes: 消息大小（字节）
func testHashWithMsgSize(attrCount int, msgSizeBytes int) {
	// 准备策略（与基准测试保持一致）
	start := time.Now()
	policy := ""
	attributes1 := []string{}
	attributes2 := []string{}
	for i := 1; i < attrCount/2; i++ {
		a1 := fmt.Sprintf("university:exam%02d", i)
		a2 := fmt.Sprintf("auth2:exam%02d", i)
		attributes1 = append(attributes1, a1)
		attributes2 = append(attributes2, a2)
		if i == 1 {
			policy = fmt.Sprintf("(%s AND %s)", a1, a2)
		} else {
			policy = fmt.Sprintf("(%s OR (%s AND %s))", policy, a1, a2)
		}
	}

	// 初始化 MAPCH
	mapch := NewMAPCH()
	if err := mapch.Setup(2048); err != nil {
		fmt.Printf("Setup 失败: %v\n", err)
		return
	}
	if err := mapch.AddAuthority("university", attributes1); err != nil {
		fmt.Printf("添加 university 失败: %v\n", err)
		return
	}
	if err := mapch.AddAuthority("auth2", attributes2); err != nil {
		fmt.Printf("添加 auth2 失败: %v\n", err)
		return
	}
	authAttributes := map[string][]string{
		"university": attributes1,
		"auth2":      attributes2,
	}
	_, err := mapch.GenerateUserKeys("user1", authAttributes)
	if err != nil {
		fmt.Printf("用户密钥生成失败: %v\n", err)
		return
	}

	// 生成指定大小的随机消息
	msgBytes := make([]byte, msgSizeBytes)
	if _, err := rand.Read(msgBytes); err != nil {
		fmt.Printf("生成随机消息失败: %v\n", err)
		return
	}
	msg := string(msgBytes) // 转换为字符串

	// 计时 HashWithPolicy
	hr, err := mapch.HashWithPolicy(msg, policy)
	elapsed := time.Since(start).Seconds() * 1000 // ms
	if err != nil {
		fmt.Printf("HashWithPolicy 失败: %v\n", err)
		return
	}

	// 输出结果
	sizeKB := float64(msgSizeBytes) / 1024
	sizeMB := sizeKB / 1024
	if sizeMB >= 1 {
		fmt.Printf("属性数: %d, 消息大小: %.2f MB, 耗时: %.2f ms\n", attrCount, sizeMB, elapsed)
	} else {
		fmt.Printf("属性数: %d, 消息大小: %.2f KB, 耗时: %.2f ms\n", attrCount, sizeKB, elapsed)
	}

	// 可选：保存陷门参数（便于后续验证）
	type TrapdoorData struct {
		P1 string `json:"p1"`
		Q1 string `json:"q1"`
		R  string `json:"r"`
		N1 string `json:"n1"`
		E  string `json:"e"`
		H  string `json:"h"`
	}
	data := TrapdoorData{
		P1: hr.P1.String(),
		Q1: hr.Q1.String(),
		R:  hr.R.String(),
		N1: hr.N1.String(),
		E:  hr.E.String(),
		H:  hr.H.String(),
	}
	jsonData, _ := json.MarshalIndent(data, "", "  ")
	filename := fmt.Sprintf("/mnt/d/experiment_data/trapdoor_%d_%d.json", attrCount, msgSizeBytes)
	os.MkdirAll("/mnt/d/dump/", 0755)
	os.WriteFile(filename, jsonData, 0644)
}

// 运行 MAPCH 基准测试
func main() {
	// 输出文件
	// outputFile := "mapch_benchmark.json"
	var results []BenchmarkResult

	for attrCount := 5; attrCount <= 50; attrCount += 5 {
		fmt.Printf("测试属性数量: %d\n", attrCount)

		// 准备策略：简单的 OR 链接
		policy := ""
		attributes1 := []string{}
		attributes2 := []string{}
		for i := 1; i < attrCount/2; i++ {
			a1 := fmt.Sprintf("university:exam%02d", i)
			a2 := fmt.Sprintf("auth2:exam%02d", i)
			attributes1 = append(attributes1, a1)
			attributes2 = append(attributes2, a2)
			if i == 1 {
				policy = fmt.Sprintf("(%s AND %s)", a1, a2)
			} else {
				policy = fmt.Sprintf("(%s OR (%s AND %s))", policy, a1, a2)
			}
		}

		// 创建 MAPCH 实例
		start := time.Now()
		mapch := NewMAPCH()
		if err := mapch.Setup(2048); err != nil {
			fmt.Printf("Setup 失败: %v\n", err)
			continue
		}

		// 添加授权机构
		if err := mapch.AddAuthority("university", attributes1); err != nil {
			fmt.Printf("添加 university 失败: %v\n", err)
			continue
		}
		if err := mapch.AddAuthority("auth2", attributes2); err != nil {
			fmt.Printf("添加 auth2 失败: %v\n", err)
			continue
		}

		// 生成用户密钥
		authAttributes := map[string][]string{
			"university": attributes1,
			"auth2":      attributes2,
		}
		userKeys, err := mapch.GenerateUserKeys("user1", authAttributes)
		if err != nil {
			fmt.Printf("用户密钥生成失败: %v\n", err)
			continue
		}
		keygenTime := time.Since(start).Seconds() * 1000
		fmt.Println("keygen_time:", keygenTime)

		// 测试加密（HashWithPolicy）

		startEnc := time.Now()
		// msg := "Hellohellohellohellohellohellohellohellohellohello"
		msgSizeBytes := 1024 * 1024
		msgBytes := make([]byte, msgSizeBytes)
		if _, err := rand.Read(msgBytes); err != nil {
			fmt.Printf("生成随机消息失败: %v\n", err)
			return
		}
		msg := string(msgBytes) // 转换为字符串
		hr, err := mapch.HashWithPolicy(msg, policy)
		encryptTime := time.Since(startEnc).Seconds() * 1000

		if err != nil {
			fmt.Printf("加密失败: %v\n", err)
			results = append(results, BenchmarkResult{AttrCount: attrCount, Success: false})
			continue
		}

		// 测试解密（GenerateCollision）
		newMsg := "WorldworldWorldworldWorldworldWorldworldWorldworld"
		startDec := time.Now()
		newHr, err := mapch.GenerateCollision(msg, newMsg, hr, userKeys)
		decryptTime := time.Since(startDec).Seconds() * 1000

		success := (err == nil)
		totalTime := encryptTime + decryptTime

		results = append(results, BenchmarkResult{
			AttrCount:   attrCount,
			EncryptTime: encryptTime,
			DecryptTime: decryptTime,
			TotalTime:   totalTime,
			Success:     success,
		})
		// 验证新哈希
		newValid := mapch.VerifyHash(newMsg, newHr)
		fmt.Printf("新哈希验证结果: %v\n", newValid)

		if newValid {
			fmt.Println("碰撞生成成功！")
			fmt.Printf("原消息: %s\n", msg)
			fmt.Printf("新消息: %s\n", newMsg)
			fmt.Printf("哈希值保持不变: %s\n", hr.H.String())
			fmt.Printf("原随机数: %s\n", hr.R.String())
			fmt.Printf("新随机数: %s\n", newHr.R.String())
		} else {
			fmt.Println("碰撞生成失败")
			// 调试信息
			fmt.Printf("调试信息:\n")
			fmt.Printf("原消息哈希验证: %v\n", mapch.VerifyHash(msg, hr))
			fmt.Printf("新消息哈希验证: %v\n", mapch.VerifyHash(newMsg, newHr))
		}
	}

	// 写入 JSON 文件
	// file, err := os.Create(outputFile)
	// if err != nil {
	// 	fmt.Printf("无法创建文件: %v\n", err)
	// 	return
	// }
	// defer file.Close()
	//
	// encoder := json.NewEncoder(file)
	// encoder.SetIndent("", "  ")
	// if err := encoder.Encode(results); err != nil {
	// 	fmt.Printf("写入 JSON 失败: %v\n", err)
	// 	return
	// }
	//
	// fmt.Printf("测试完成，结果已写入 %s\n", outputFile)

	// for attrCount := 10; attrCount <= 100; attrCount += 10 {
	// 	testHashOnly(attrCount, "/mnt/d/experiment_data/")
	// }

	// fmt.Println("\n--- 测试不同消息大小耗时 ---")
	// sizes := []int{1024 * 1024}
	// for attrCount := 5; attrCount <= 50; attrCount += 5 {
	// 	for _, size := range sizes {
	// 		testHashWithMsgSize(attrCount, size)
	// 	}
	// }
}
