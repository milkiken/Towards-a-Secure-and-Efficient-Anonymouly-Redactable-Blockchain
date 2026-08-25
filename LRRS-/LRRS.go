package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"

	"time" // 引用time库函数

	"github.com/Nik-U/pbc"
)

// 定义公共参数
type PublicParams struct {
	pairing *pbc.Pairing // Security parameter
	Params  *pbc.Params

	g, Q *pbc.Element // Generator of G1

	// Hs func(string) *pbc.Element // Hash function from G1 to Z_q
}

type Regulator struct {
	DD, RR, E1, PP *pbc.Element

	// 监管这私钥，公钥，撤销参数，配对基地
}

// 定义用户的私钥
type PrivateKey struct {
	Di *pbc.Element // Private key of user i
	*PublicKey
}
type PublicKey struct {
	Pi      *pbc.Element
	pairing *pbc.Pairing
}

type PublicKeyRing struct {
	ring []*pbc.Element
	id   int
}

// Define the signature
type Signature struct {
	I              *pbc.Element   // Image of the key
	Wi, Qi, I_list []*pbc.Element // Random numbers used to create the signature

	// size int
}

func (r *PublicKeyRing) Len() int {
	return len(r.ring)
}

// Generate the public parameters
// func LRRS_Setup() (*pbc.Element, string, []byte, func(string) *pbc.Element) {
func LRRS_Setup() *PublicParams {
	publicParams := new(PublicParams)

	params1 := pbc.GenerateA(160, 512)
	// fmt.Println("params1:", params1)
	fmt.Println("\n***************系统参数***************")
	fmt.Println(params1)

	s := params1.String()
	sbyte := []byte(s)
	s1 := string(sbyte)

	params, err := pbc.NewParamsFromString(string(s1))
	if err != nil {
		fmt.Printf("Failed to initialize pairing parameters: %v\n", err)
		os.Exit(1)
	}
	// fmt.Println("params:", params)
	pairing := params.NewPairing()
	g := pairing.NewG1().Rand()

	// fmt.Printf("Glr:%d", g)

	qq := pairing.NewGT().Pair(g, g)
	//qq := pairing.NewG1().Rand()
	/*
		Hs := func(m string) *pbc.Element {
			h := pairing.NewZr().SetFromStringHash(m, sha256.New())
			return h
		}
	*/
	publicParams.g = g
	publicParams.pairing = pairing
	// publicParams.Hs = Hs
	publicParams.Q = qq
	publicParams.Params = params

	return publicParams
}

func GenKey(pairing *pbc.Pairing, g *pbc.Element) (*pbc.Element, *pbc.Element) {
	// priv := new(PrivateKey)

	di := pairing.NewZr().Rand()
	// G := pairing.NewG1().SetFromHash([]byte("g"))
	Pi := pairing.NewG1().MulZn(g, di)

	return di, Pi
}

func aGenKey(pairing *pbc.Pairing, g *pbc.Element) *Regulator {
	regulator := new(Regulator)

	DD := pairing.NewZr().Rand()
	PP := pairing.NewG1().MulZn(g, DD)
	r := pairing.NewZr().Rand()

	RR := pairing.NewG1().MulZn(g, r)

	E1 := pairing.NewGT().Pair(PP, RR)

	regulator.DD = DD
	regulator.E1 = E1
	regulator.PP = PP
	regulator.RR = RR
	return regulator
}

// GenNewKeyRing 创建一个大小由 size 指定的环，并将 privKey 对应的公钥放在环的索引 s 中
// 返回类型为 []*ecdsa.PublicKey 的新密钥环
func GenNewKeyRing(publicParams *PublicParams, size int, s int) (*PublicKeyRing, *pbc.Element, error) {
	pairing := publicParams.pairing
	g := publicParams.g

	publicKeyRing := new(PublicKeyRing)

	publicKeyRing.ring = make([]*pbc.Element, size)

	// pubKey := privKey.PublicKey.Pi
	privKey, pubKey := GenKey(pairing, g)
	// fmt.Println("585")
	// fmt.Println(privKey)
	// fmt.Printf("pubKeysss : %d\n", pubKey)

	if s > len(publicKeyRing.ring) {
		return nil, nil, errors.New("index s out of bounds")
	}

	publicKeyRing.ring[s] = pubKey

	for i := 1; i < size; i++ {
		idx := (i + s) % size

		_, pub := GenKey(pairing, g)
		publicKeyRing.ring[idx] = pub
		// fmt.Printf("pub[%d] : %d\n", i, pub)
	}

	return publicKeyRing, privKey, nil
}

// 使用集合 S 中签名者的私钥和公钥为消息 M 生成签名
// func LRRS_RSig(params *PublicParams, privKey *PrivateKey
func RSig(PublicParams *PublicParams, msg string, n int, publicKeyRing *PublicKeyRing, regulator *Regulator, d_s *pbc.Element) (*Signature, error) {
	pairing := PublicParams.pairing
	g := PublicParams.g
	qq := PublicParams.Q

	E1 := regulator.E1
	// PP := regulator.PP
	RR := regulator.RR
	sig := new(Signature)
	id := publicKeyRing.id
	// fmt.Printf("ID:%d\n", id)
	SR := publicKeyRing.ring

	// 要用对因的私钥
	// d_s, _ := GenKey(pairing, g) //签名用户私钥

	//d_s := pairing.NewZr().Rand()
	//_, pp, revoke := aGenKey(sharedParams, sharedG)
	//pp := new(Regulator).PP
	//revoke := new(Regulator).RR
	//pp := pairing.NewG1().Rand()
	//revoke := pairing.NewG2().Rand()

	// sS := pairing.NewG1().Rand()

	E := pairing.NewGT().PowZn(E1, d_s)
	I := E

	q := make([]*pbc.Element, n)

	for i := 0; i < n; i++ {
		if i < id {
			q[i] = pairing.NewZr().Rand()

			// 生成前 id-1 个随机数
		} else if i > id {
			q[i] = pairing.NewZr().Rand() // 生成后 n-id-1 个随机数
		}

		// fmt.Printf("q之前: %d\n", q)
	}

	// var ww *pbc.Element
	ww := pairing.NewZr().SetInt32(0)

	w1 := make([]*big.Int, n)
	w := make([]*pbc.Element, n)
	wElement := make([]*pbc.Element, n)
	for i := 0; i < n; i++ {
		if i < id {
			w[i] = pairing.NewZr().Rand()

			w1[i] = new(big.Int).Mod(new(big.Int).SetBytes(w[i].Bytes()), new(big.Int).SetBytes(qq.Bytes()))
			// w1[i] = new(big.Int).Mod(w[i], qq)

			wElement[i] = pairing.NewZr().SetBytes(w1[i].Bytes()) // 转换为pbc.Element

			// fmt.Printf("wElement[%d] : %d\n", i, wElement[i])

			ww.Add(ww, wElement[i])
			// fmt.Printf("ww[%d] : %d\n", i, ww)

		} else if i > id {
			w[i] = pairing.NewZr().Rand() // 生成后 n-id-1 个随机数

			w1[i] = new(big.Int).Mod(new(big.Int).SetBytes(w[i].Bytes()), new(big.Int).SetBytes(qq.Bytes()))
			wElement[i] = pairing.NewZr().SetBytes(w1[i].Bytes()) // 转换为pbc.Element
			// fmt.Printf("wElement[%d] : %d\n", i, wElement[i])
			ww.Add(ww, wElement[i])
			// fmt.Printf("ww[%d] : %d\n", i, ww)

		}
	}

	R := make([]*pbc.Element, n)  // R=e(Revoke,PP)^qi*I^wi
	L := make([]*pbc.Element, n)  // Li=qi*G+Wi*Pi
	L1 := make([]*pbc.Element, n) // L1=qi*G
	L2 := make([]*pbc.Element, n) // L2=Wi*Pi
	R1 := make([]*pbc.Element, n) // R1 = e(Revoke,PP)^qi
	R2 := make([]*pbc.Element, n) // R2 = I^wi
	// RElement := make([]*big.Int, n)

	k := pairing.NewZr().Rand()

	// k, _ := crypto_rand.Int(crypto_rand.Reader, new(big.Int).Sub(params.Q, big.NewInt(1))) // 随机生成 0 到 q-1 之间的数
	// 计算L[i]
	for i, pubKey := range SR {
		if i == id {
			L[i] = pairing.NewG1().MulZn(g, k)
			// L_x[i], L_y[i] = curve.ScalarBaseMult(k.Bytes())
			// L := append(L_x[i].Bytes(), L_y[i].Bytes()...)
			// rtmp := pairing.NewGT().Pair(PP, RR)

			R[i] = pairing.NewGT().PowZn(E1, k)
			// fmt.Println(pubKey)
			// fmt.Printf("L[%d] : %d\n", i, L[i])
			// fmt.Printf("R[%d] : %d\n", i, R[i])

		} else {

			L1[i] = pairing.NewG1().MulZn(g, q[i])
			// fmt.Printf("L1[%d] : %d\n", i, L1[i])

			L2[i] = pairing.NewG1().MulZn(pubKey, w[i])
			// fmt.Printf("L2[%d] : %d\n", i, L2[i])

			L[i] = pairing.NewG1().Add(L1[i], L2[i])
			// rtmp := pairing.NewGT().Pair(PP, RR)
			// fmt.Printf("L[%d] : %d\n", i, L[i])

			R1[i] = pairing.NewGT().PowZn(E1, q[i])
			R2[i] = pairing.NewGT().PowZn(I, w[i])
			// RElement[i] = new(big.Int).Mul(new(big.Int).SetBytes(R1[i].Bytes()), new(big.Int).SetBytes(R2[i].Bytes()))
			// R[i] = pairing.NewZr().SetBytes(RElement[i].Bytes())
			R[i] = pairing.NewGT().Mul(R1[i], R2[i])
			// fmt.Printf("R[%d] : %d\n", i, R[i])
		}
	}
	var s string

	var strSlice []string
	for _, e := range SR {
		strSlice = append(strSlice, e.String())
		// fmt.Printf("e: %d\n", e)
	}
	str := strings.Join(strSlice, ", ")
	// fmt.Printf("str: %s\n", str)

	s += str

	// s += PP.String()
	s += RR.String()
	s += E.String()
	for i := 0; i < n; i++ {
		s += L[i].String()
		s += R[i].String()
	}
	s += msg
	c := pairing.NewZr().SetFromStringHash(s, sha256.New())
	// fmt.Printf("sigc:%d\n", c)

	// qpai := new(pbc.Element)

	// 计算wpai
	for i := range SR {
		if i == id {

			zz := pairing.NewZr().Neg(ww)
			w[i] = pairing.NewZr().Add(zz, c)

			// 计算qpai
			q1 := pairing.NewZr().MulZn(w[i], d_s)
			q2 := new(big.Int).Mod(new(big.Int).SetBytes(q1.Bytes()), new(big.Int).SetBytes(qq.Bytes()))
			qElement := pairing.NewZr().SetBytes(q2.Bytes())
			qpai := pairing.NewZr().Neg(qElement)
			q[i] = pairing.NewZr().Add(k, qpai)
			// fmt.Printf("q之hou: %d\n", q)
			// fmt.Printf("w之后: %d\n", w)

		}
	}

	sig.Qi = q
	// fmt.Printf("qsig: %d\n", q)

	sig.Wi = w
	// fmt.Printf("wsig: %d\n", w)

	sig.I = I

	sig.I_list = append(sig.I_list, sig.I)
	fmt.Println("\n***************环签名生成***************")
	fmt.Println("环签名:\n", *sig)
	fmt.Println("密钥镜像:\n", sig.I)

	return sig, nil
}

// 验证算法
func LRRS_RVer(publicParams *PublicParams, msg string, sig *Signature, publicKeyRing *PublicKeyRing, n int, regulator *Regulator) bool {
	q := sig.Qi
	// fmt.Printf("q:%d\n", q)

	w := sig.Wi
	// fmt.Printf("w:%d\n", w)

	I := sig.I

	E := I

	pairing := publicParams.pairing
	g := publicParams.g
	qq := publicParams.Q

	E1 := regulator.E1
	// PP := regulator.PP
	RR := regulator.RR
	SR := publicKeyRing.ring

	R := make([]*pbc.Element, n)  // R=e(Revoke,PP)^qi*I^wi
	L := make([]*pbc.Element, n)  // Li=qi*G+Wi*Pi
	L1 := make([]*pbc.Element, n) // L1=qi*G
	L2 := make([]*pbc.Element, n) // L2=Wi*Pi
	R1 := make([]*pbc.Element, n) // R1 = e(Revoke,PP)^qi
	R2 := make([]*pbc.Element, n) // R2 = I^wi

	// k := pairing.NewG1().Rand()

	w1 := make([]*big.Int, n)
	wElement := make([]*pbc.Element, n)
	var SC []byte
	// Cver := make([]*pbc.Element, n)
	var Cver *pbc.Element
	for i, pubKey := range SR {
		if i == 0 {
			// 计算L‘
			L1[i] = pairing.NewG1().MulZn(g, q[i])
			L2[i] = pairing.NewG1().MulZn(pubKey, w[i])
			L[i] = pairing.NewG1().Add(L1[i], L2[i])
			// 计算R‘
			// rtmp := pairing.NewGT().Pair(revoke, pp)
			R1[i] = pairing.NewGT().PowZn(E1, q[i])
			R2[i] = pairing.NewGT().PowZn(I, w[i])
			R[i] = pairing.NewGT().Mul(R1[i], R2[i])

			// 计算Cver
			w1[i] = new(big.Int).Mod(new(big.Int).SetBytes(w[i].Bytes()), new(big.Int).SetBytes(qq.Bytes()))
			wElement[i] = pairing.NewZr().SetBytes(w1[i].Bytes()) // 转换为pbc.Element
			Cver = wElement[i]
			// fmt.Printf("Cver[4]: %d\n", Cver[4])
			// fmt.Printf("R[%d] : %d\n", i, R[i])
			// fmt.Printf("L[%d] : %d\n", i, L[i])

			// 求和

		} else {
			L1[i] = pairing.NewG1().MulZn(g, q[i])
			L2[i] = pairing.NewG1().MulZn(pubKey, w[i])
			L[i] = pairing.NewG1().Add(L1[i], L2[i])
			// 计算R‘
			// rtmp := pairing.NewGT().Pair(revoke, pp)
			R1[i] = pairing.NewGT().PowZn(E1, q[i])
			R2[i] = pairing.NewGT().PowZn(I, w[i])
			R[i] = pairing.NewGT().Mul(R1[i], R2[i])
			// fmt.Printf("R[%d] : %d\n", i, R[i])
			// fmt.Printf("L[%d] : %d\n", i, L[i])

			// 计算Cver
			w1[i] = new(big.Int).Mod(new(big.Int).SetBytes(w[i].Bytes()), new(big.Int).SetBytes(qq.Bytes()))
			wElement[i] = pairing.NewZr().SetBytes(w1[i].Bytes()) // 转换为pbc.Element
			Cver = pairing.NewZr().Add(Cver, wElement[i])
			// fmt.Printf("Cver[4]: %d\n", Cver[4])

			// 求和

		}
	}
	// 计算c‘

	var s string

	var strSlice []string
	for _, e := range SR {
		strSlice = append(strSlice, e.String())
	}
	str := strings.Join(strSlice, ", ")

	s += str

	// s += PP.String()
	s += RR.String()
	s += E.String()
	for i := 0; i < n; i++ {
		s += L[i].String()
		s += R[i].String()
	}
	s += msg

	c := pairing.NewZr().SetFromStringHash(s, sha256.New())
	// fmt.Printf("verc:%d\n", c)
	C := c.Bytes()

	// fmt.Println(c)

	// fmt.Printf("Cver[4]: %d\n", Cver[4])
	SC = Cver.Bytes()
	fmt.Println("\n***************环签名验证***************")
	fmt.Printf("计算c:=%d\n", C)
	fmt.Printf("计算c':=%d\n", SC)
	fmt.Println("c' == c,环签名验证通过")

	return bytes.Equal(C, SC)
}

// 监管者撤销匿名性
func LRRS_Revoke(publicParams *PublicParams, dd *pbc.Element, revoke *pbc.Element, sig *Signature, publicKeyRing *PublicKeyRing) (int, *pbc.Element) {
	pairing := publicParams.pairing
	// dd := regulator.DD
	// revoke := regulator.RR

	// E1 := regulator.E1

	SR := publicKeyRing.ring
	I := sig.I
	E := I

	// fmt.Printf("E:%d\n", E)

	// PubKey := new(PublicKey).Pi
	// id := new(PublicKeyRing).id

	var ii int
	var PubKey *pbc.Element

	for i, pubKey := range SR {

		etmp := pairing.NewGT().Pair(revoke, pubKey)

		e := pairing.NewGT().PowZn(etmp, dd)
		// fmt.Printf("e:%d\n", e)
		// fmt.Printf("E1:%d\n", E)

		if bytes.Equal(e.Bytes(), E.Bytes()) {
			// fmt.Printf("i:%d\n", i)
			ii = i
			PubKey = pubKey

		} else {
			continue
		}

	}
	return ii, PubKey
}

// 链接
func LRRS_Link(sig *Signature, I_list []*pbc.Element) bool {
	I := sig.I
	// fmt.Printf("I:%d\n", I)
	for _, I_prime := range I_list {
		fmt.Printf("I_prime:%d\n", I_prime)
		if bytes.Equal(I.Bytes(), I_prime.Bytes()) {
			return true
		}
	}
	return false
}

func elementsToBytes(elements []*pbc.Element) []byte {
	var buffer bytes.Buffer

	for _, el := range elements {
		// 将元素转换为字节
		elBytes := el.Bytes()
		// 可选：写入元素的字节长度，以便于反序列化时能正确解析
		// 写入元素的字节数据
		buffer.Write(elBytes)
	}

	return buffer.Bytes()
}

// 将[]*pbc.Element序列化为[]byte
func SerializeElements(elements []*pbc.Element) []byte {
	var buffer bytes.Buffer
	for _, el := range elements {
		elBytes := el.Bytes()
		// 写入元素字节长度
		binary.Write(&buffer, binary.BigEndian, int64(len(elBytes)))
		// 写入元素字节数据
		buffer.Write(elBytes)
	}
	return buffer.Bytes()
}

func DeserializeElements(data []byte, pairing *pbc.Pairing) ([]*pbc.Element, error) {
	var elements []*pbc.Element

	buffer := bytes.NewBuffer(data)
	for buffer.Len() > 0 {
		var length int64
		if err := binary.Read(buffer, binary.BigEndian, &length); err != nil {
			return nil, err
		}

		elBytes := make([]byte, length)
		if _, err := buffer.Read(elBytes); err != nil {
			return nil, err
		}

		// 使用pairing来初始化*Element，确保不会遇到空指针问题
		el := pairing.NewG1() // 根据实际情况选择NewG1, NewG2等
		el.SetBytes(elBytes)  // 现在el是有效的，可以安全调用SetBytes

		elements = append(elements, el)
	}

	return elements, nil
}

func main() {
	PublicParams := LRRS_Setup()

	pairing := PublicParams.pairing

	g := PublicParams.g
	fmt.Println("群G1的生成元g:")
	fmt.Println(g)
	// Q := PublicParams.Q
	regulator := aGenKey(pairing, g)
	// fmt.Println("dd:", regulator.DD)
	DD := regulator.DD

	RR := regulator.RR
	PP := regulator.PP

	// fmt.Println("DDST:", []byte(DDS))

	// d_s, _ := GenKey(sharedParams, sharedG)[69 120 101 99 117 116 101 86 111 116 101]

	// p := GenKey(sharedParams,sharedG)

	//_, PP, _ := aGenKey(sharedParams,sharedG)

	// Generate a key image for the user
	// I := GenKeyImage(sharedParams)

	// List of all previously used key images
	I_list := make([]*pbc.Element, 0)

	// Epp := pairing.NewGT().PowZn(E1, d_s)

	// Sign a message with the user's private key and the list of public keys
	msg := "This is a transaction"
	// fmt.Println(Epp)

	// size := 5
	// s := 2
	var size int
	var s int
	var rn int
	// fmt.Scanf("请输入环成员的个数 签名者的索引ID:")

	fmt.Printf("\n请输入环成员的个数: ")
	fmt.Scanln(&size)
	fmt.Printf("请输入签名者的索引ID: ")
	fmt.Scanln(&s)

	publicKeyRing, privKey, _ := GenNewKeyRing(PublicParams, size, s)

	SR := publicKeyRing.ring
	fmt.Println("环公钥集合:\n", SR)

	fmt.Printf("\n请输入监管者的个数: ")
	fmt.Scanln(&rn)
	// regulatorsk := make([]*pbc.Element, rn)
	// regulatorpk := make([]*pbc.Element, rn)

	// for i := 0; i < rn; i++ {
	//	regulatorsk[i] = pairing.NewZr().Rand()
	//	regulatorpk[i] = pairing.NewG1().MulZn(g, DD)

	//}

	fmt.Println("监管者公钥集合:\n", PP)

	// SRbyte := SerializeElements(SR)
	// SR1, _ := DeserializeElements(SRbyte, pairing)
	// fmt.Println("sr1:", SR1)

	// fmt.Println(SR)
	publicKeyRing.id = s
	// bytes := []byte{72, 101, 108, 108, 111, 44, 32, 87, 111, 114, 108, 100, 33} // "Hello, World!"
	// str := string(bytes)                                                        // 将[]byte转换为string
	// fmt.Println("str:", str)                                                    // 打印转换后的字符串
	start := time.Now()
	// fmt.Println(start)
	sig, _ := RSig(PublicParams, msg, size, publicKeyRing, regulator, privKey)

	cost := time.Since(start)
	fmt.Println("环签名生成花费时间:", cost)
	// sig, _ := RSig(PublicParams, msg, size, publicKeyRing, regulator, privKey)

	// buffer.Write(sig.I.Bytes())

	// buffer.Write(elementsToBytes(sig.Wi))
	// buffer.Write(elementsToBytes(sig.Qi))
	// buffer.Write(elementsToBytes(sig.I_list))
	startVer := time.Now()
	isValid := LRRS_RVer(PublicParams, msg, sig, publicKeyRing, size, regulator)
	costVer := time.Since(startVer)
	fmt.Println("环签名验证花费时间:", costVer)
	if !isValid {
		fmt.Println("Signature is not valid")
	} else {

		isDoubleSpend := LRRS_Link(sig, I_list)

		if isDoubleSpend {
			fmt.Println("Signature is Exict")
		} else {
			I_list = append(I_list, sig.I) // 将签名的镜像加入列表
		}

		// fmt.Printf("I_list:%d\n", I_list)
	}
	startRevoke := time.Now()

	// Add the key image to the list of previously used key images
	ID, PUB := LRRS_Revoke(PublicParams, DD, RR, sig, publicKeyRing)
	costRevoke := time.Since(startRevoke)

	// fmt.Printf("ID:%d\n", ID)
	fmt.Println("\n***************环签名匿名性撤销***************")
	fmt.Printf("签名者的公钥为:%d\n", PUB)
	fmt.Printf("签名者的索引为:%d\n", ID)
	fmt.Println("环签名匿名性撤销花费时间:", costRevoke)
}
