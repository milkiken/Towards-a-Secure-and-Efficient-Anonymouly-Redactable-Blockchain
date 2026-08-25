package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"hash"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"time" // 新增

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/keybase/go-crypto/brainpool"
	"golang.org/x/crypto/sha3"
)

// Zinv values for brainpool R type
type Zinv struct {
	Zinv2 *big.Int
	Zinv3 *big.Int
}

// TwistedCurves maps curve names to twisted curves.
var TwistedCurves = map[string]func() elliptic.Curve{
	"brainpoolP256r1": brainpool.P256r1,
	"brainpoolP384r1": brainpool.P384r1,
	"brainpoolP512r1": brainpool.P512r1,
}

// BrainpoolParentCurves maps twisted curves with untwisted parents.
var BrainpoolParentCurves = map[string]func() elliptic.Curve{
	"brainpoolP256r1": brainpool.P256t1,
	"brainpoolP384r1": brainpool.P384t1,
	"brainpoolP512r1": brainpool.P512t1,
}

// BrainpoolZ maps Z values required by GetZinv for function fromTwisted.
var BrainpoolZ = map[string]string{
	"brainpoolP256r1": "3E2D4BD9597B58639AE7AA669CAB9837CF5CF20A2C852D10F655668DFC150EF0",
	"brainpoolP384r1": "41DFE8DD399331F7166A66076734A89CD0D2BCDB7D068E44E1F378F41ECBAE97D2D63DBC87BCCDDCCC5DA39E8589291C",
	"brainpoolP512r1": "12EE58E6764838B69782136F0F2D3BA06E27695716054092E60A80BEDB212B64E585D90BCE13761F85C3F1D2A64E3BE8FEA2220F01EBA5EEB0F35DBD29D922AB",
}

// BrainpoolZinv inverzed Zinv.
var BrainpoolZinv = map[string]Zinv{}

// GetZinv returns values zinv2, zinv3 for given curve.
func GetZinv(curveName string) (*big.Int, *big.Int) {
	if _, found := BrainpoolZinv[curveName]; !found {
		curve := TwistedCurves[curveName]()
		params := curve.Params()
		z, _ := new(big.Int).SetString(BrainpoolZ[curveName], 16)
		zinv := new(big.Int).ModInverse(z, params.P)
		BrainpoolZinv[curveName] = Zinv{
			Zinv2: new(big.Int).Exp(zinv, big.NewInt(2), params.P),
			Zinv3: new(big.Int).Exp(zinv, big.NewInt(3), params.P),
		}
	}
	return BrainpoolZinv[curveName].Zinv2, BrainpoolZinv[curveName].Zinv3
}

var OIDHashers = map[string]func() hash.Hash{
	"2.16.840.1.101.3.4.2.7":  sha3.New224,
	"2.16.840.1.101.3.4.2.8":  sha3.New256,
	"2.16.840.1.101.3.4.2.9":  sha3.New384,
	"2.16.840.1.101.3.4.2.10": sha3.New512,
}

var OIDCurves = map[string]func() elliptic.Curve{
	"1.3.132.0.33":          elliptic.P224,    // secp224r1 : NIST/SECG curve over a 224 bit prime field
	"1.2.840.10045.3.1.7":   elliptic.P256,    // prime256v1 (secp256r1): X9.62/SECG curve over a 256 bit prime field
	"1.3.132.0.34":          elliptic.P384,    // secp384r1 : NIST/SECG curve over a 384 bit prime field
	"1.3.132.0.35":          elliptic.P521,    // secp521r1 : NIST/SECG curve over a 521 bit prime field
	"1.3.36.3.3.2.8.1.1.7":  brainpool.P256r1, // brainpoolP256r1: RFC 5639 curve over a 256 bit prime field
	"1.3.36.3.3.2.8.1.1.8":  brainpool.P256t1, // brainpoolP256t1: RFC 5639 curve over a 256 bit prime field
	"1.3.36.3.3.2.8.1.1.11": brainpool.P384r1, // brainpoolP384r1: RFC 5639 curve over a 384 bit prime field
	"1.3.36.3.3.2.8.1.1.12": brainpool.P384t1, // brainpoolP384t1: RFC 5639 curve over a 384 bit prime field
	"1.3.36.3.3.2.8.1.1.13": brainpool.P512r1, // brainpoolP512r1: RFC 5639 curve over a 512 bit prime field
	"1.3.36.3.3.2.8.1.1.14": brainpool.P512t1, // brainpoolP512t1: RFC 5639 curve over a 512 bit prime field
	// "1.3.132.0.10":          crypto.S256,      // secp256k1 : SECG curve over a 256 bit prime field
	// "1.3.132.0.10": func() elliptic.Curve {
	//      return secp.S256()
	// },
}

func GetHasher(oid asn1.ObjectIdentifier) (func() hash.Hash, bool) {
	fnc, ok := OIDHashers[oid.String()]
	return fnc, ok
}

func GetCurve(oid asn1.ObjectIdentifier) (func() elliptic.Curve, bool) {
	curve, ok := OIDCurves[oid.String()]
	return curve, ok
}

func CreateOID(s string) asn1.ObjectIdentifier {
	numbers := strings.Split(s, ".")
	oid := make(asn1.ObjectIdentifier, len(numbers))
	for i, s := range numbers {
		n, err := strconv.Atoi(s)
		if err != nil {
			panic(err)
		}
		oid[i] = n
	}
	return oid
}

func GetHasherOID(fnc func() hash.Hash) (asn1.ObjectIdentifier, int) {
	refFnc := reflect.ValueOf(fnc)
	for key, value := range OIDHashers {
		if reflect.ValueOf(value) == refFnc {
			return CreateOID(key), Success
		}
	}
	return asn1.ObjectIdentifier{}, OIDHasherNotFound
}

func GetCurveOID(curve func() elliptic.Curve) (asn1.ObjectIdentifier, int) {
	refFnc := reflect.ValueOf(curve)
	for key, value := range OIDCurves {
		if reflect.ValueOf(value) == refFnc {
			return CreateOID(key), Success
		}
	}
	return asn1.ObjectIdentifier{}, OIDCurveNotFound
}

func GetCurveOIDForCurve(curve elliptic.Curve) (asn1.ObjectIdentifier, int) {
	for key, fncCurve := range OIDCurves {
		if fncCurve() == curve {
			return CreateOID(key), Success
		}
	}
	return asn1.ObjectIdentifier{}, OIDCurveNotFound
}

type PointData struct {
	X []byte
	Y []byte
}

type Signature struct {
	Name       string
	Version    int
	CurveOID   asn1.ObjectIdentifier
	HasherOID  asn1.ObjectIdentifier
	KeyImage   PointData
	Checksum   []byte
	Signatures [][]byte
}

type FoldedPublicKeys struct {
	Name      string
	CurveOID  asn1.ObjectIdentifier
	HasherOID asn1.ObjectIdentifier
	Digest    []byte
	Keys      [][]byte
}

var CurveCodes = map[string]func() elliptic.Curve{
	"secp224r1":       elliptic.P224,    // NIST/SECG curve over a 224 bit prime field
	"prime256v1":      elliptic.P256,    // X9.62/SECG curve over a 256 bit prime field
	"secp384r1":       elliptic.P384,    // NIST/SECG curve over a 384 bit prime field
	"secp521r1":       elliptic.P521,    // NIST/SECG curve over a 521 bit prime field
	"brainpoolP256r1": brainpool.P256r1, // RFC 5639 curve over a 256 bit prime field
	"brainpoolP256t1": brainpool.P256t1, // RFC 5639 curve over a 256 bit prime field
	"brainpoolP384r1": brainpool.P384r1, // RFC 5639 curve over a 384 bit prime field
	"brainpoolP384t1": brainpool.P384t1, // RFC 5639 curve over a 384 bit prime field
	"brainpoolP512r1": brainpool.P512r1, // RFC 5639 curve over a 512 bit prime field
	"brainpoolP512t1": brainpool.P512t1, // RFC 5639 curve over a 512 bit prime field
	// "secp256k1":       crypto.S256,      // SECG curve over a 256 bit prime field
	// "secp256k1": func() elliptic.Curve {
	//      return secp.S256()
	// },
}

var HashCodes = map[string]func() hash.Hash{
	"sha3-224": sha3.New224,
	"sha3-256": sha3.New256,
	"sha3-384": sha3.New384,
	"sha3-512": sha3.New512,
}

const (
	Origin                            = "github.com/zbohm/lirisi"
	SignatureVersion                  = 1
	Success                           = 0
	PrivateKeyNotFitPublic            = 1
	InsufficientNumberOfPublicKeys    = 2
	PrivateKeyPositionOutOfRange      = 3
	PrivateKeyNotFoundAmongPublicKeys = 4
	UnexpectedCurveType               = 5
	UnexpectedHashType                = 6
	IncorrectNumberOfSignatures       = 7
	InvalidKeyImage                   = 8
	IncorrectChecksum                 = 9
	OIDHasherNotFound                 = 10
	OIDCurveNotFound                  = 11
	UnsupportedCurveHashCombination   = 12
	PointWasNotFound                  = 13
	DecodePEMFailure                  = 14
	UnexpectedRestOfSignature         = 15
	Asn1MarshalFailed                 = 16
	EncodePEMFailed                   = 17
	InvalidPointCoordinates           = 18
	NilPointCoordinates               = 19
	ParseECPrivateKeyFailure          = 20
	Asn1UnmarshalFailed               = 21
	MarshalPKIXPublicKeyFailed        = 22
	ParsePKIXPublicKeyFailed          = 23
)

var ErrorMessages = map[int]string{
	PrivateKeyNotFitPublic:            "Private key not fit public.",
	InsufficientNumberOfPublicKeys:    "Insufficient number of public keys.",
	PrivateKeyPositionOutOfRange:      "Private key position out of range.",
	PrivateKeyNotFoundAmongPublicKeys: "Private key not found among public keys.",
	UnexpectedCurveType:               "Unexpected curve type.",
	UnexpectedHashType:                "Unexpected hash type.",
	IncorrectNumberOfSignatures:       "Incorrect number of signatures.",
	InvalidKeyImage:                   "Invalid key image.",
	IncorrectChecksum:                 "Incorrect checksum.",
	OIDHasherNotFound:                 "OID hasher not found.",
	OIDCurveNotFound:                  "OID curve not found.",
	UnsupportedCurveHashCombination:   "Unsupported curve hash combination.",
	PointWasNotFound:                  "A point on the curve was not found. Please try another case identigier.",
	DecodePEMFailure:                  "Decode PEM failed.",
	UnexpectedRestOfSignature:         "Unexpected rest at the end of signature.",
	Asn1MarshalFailed:                 "ASN1 Marshal failed.",
	EncodePEMFailed:                   "PEM Encode failed.",
	InvalidPointCoordinates:           "Invalid point coordinates.",
	NilPointCoordinates:               "Nil point coordinates.",
	ParseECPrivateKeyFailure:          "Parse EC private key failed.",
	Asn1UnmarshalFailed:               "ASN1 Unmarshal Failed.",
	MarshalPKIXPublicKeyFailed:        "Marshal PKIX public key falied.",
	ParsePKIXPublicKeyFailed:          "Parse PKIX public key falied.",
}

func GetCurveName(curve elliptic.Curve) string {
	for name, fncCurve := range CurveCodes {
		if fncCurve() == curve {
			return name
		}
	}
	return ""
}

func GetHasherName(fnc func() hash.Hash) string {
	refFnc := reflect.ValueOf(fnc)
	for name, fncHash := range HashCodes {
		if reflect.ValueOf(fncHash) == refFnc {
			return name
		}
	}
	return ""
}

type FactoryContext struct {
	Curve  elliptic.Curve
	Hasher func() hash.Hash
}

type Point struct {
	x, y *big.Int
}

func (p PointData) Bytes() []byte {
	return append(p.X, p.Y...)
}

func (p Point) Bytes() []byte {
	return append(p.x.Bytes(), p.y.Bytes()...)
}

func (fc FactoryContext) MakeDigest(data []byte) []byte {
	h := fc.Hasher()
	if _, err := h.Write(data); err != nil {
		panic(err)
	}
	return h.Sum(nil)
}

func (fc FactoryContext) PointScalarMult(p Point, n []byte) Point {
	x, y := fc.Curve.ScalarMult(p.x, p.y, n)
	return Point{x, y}
}

func (fc FactoryContext) PointAdd(p1, p2 Point) Point {
	if p1.x == nil {
		return p2
	}
	x, y := fc.Curve.Add(p1.x, p1.y, p2.x, p2.y)
	return Point{x, y}
}

func (fc FactoryContext) getSignatureDigest(
	publicKeysDigest []byte,
	privateImage Point,
	messageDigest []byte,
	gsiYici Point,
	hsiYci Point,
) []byte {
	buff := append(publicKeysDigest, privateImage.Bytes()...)
	buff = append(buff, gsiYici.Bytes()...)
	buff = append(buff, hsiYci.Bytes()...)
	buff = append(buff, messageDigest...)
	return fc.MakeDigest(buff)
}

func (fc FactoryContext) HashPublicKeysIntoPoint(publicKeyPoints []Point, caseIdentifier []byte) Point {
	buff := append(PointsToBytes(publicKeyPoints), caseIdentifier...)
	x, y := fc.FindPointOnCurve(BuffToInt(fc.MakeDigest(buff)))
	return Point{x, y}
}

func (fc FactoryContext) FindPointOnCurve(value *big.Int) (*big.Int, *big.Int) {
	var x, y *big.Int
	var i int64
	var curve elliptic.Curve

	curveType, isTwistedBrainpool := BrainpoolParentCurves[fc.Curve.Params().Name]
	if isTwistedBrainpool {
		curve = curveType()
	} else {
		curve = fc.Curve
	}
	params := curve.Params()

	x = value.ModSqrt(value, params.P)

	for i = 0; i < 0x2a; i++ {
		if x != nil {
			y = CurvePolynomial(params, x)
			if y != nil {
				y = y.ModSqrt(y, params.P)
			}
			if y != nil {
				if curve.IsOnCurve(x, y) {
					if isTwistedBrainpool {
						x, y = fc.fromTwisted(x, y)
					}
					return x, y
				}
			}
		}
		x = value.ModSqrt(value.Add(value, big.NewInt(i)), params.P)
	}
	return nil, nil
}

func CurvePolynomial(params *elliptic.CurveParams, x *big.Int) *big.Int {
	x3 := new(big.Int).Mul(x, x)
	x3.Mul(x3, x) // x³
	if params.Name != "" {
		threeX := new(big.Int).Lsh(x, 1)
		threeX.Add(threeX, x)
		x3.Sub(x3, threeX)
	}
	if params.B != nil {
		x3.Add(x3, params.B)
	}
	x3.Mod(x3, params.P)
	return x3
}

func (fc FactoryContext) fromTwisted(tx, ty *big.Int) (*big.Int, *big.Int) {
	var x, y big.Int

	params := fc.Curve.Params()
	zinv2, zinv3 := GetZinv(params.Name)
	x.Mul(tx, zinv2)
	x.Mod(&x, params.P)
	y.Mul(ty, zinv3)
	y.Mod(&y, params.P)

	return &x, &y
}

func getRandomBytes(max *big.Int) []byte {
	value, err := rand.Int(rand.Reader, max)
	if err != nil {
		panic(err)
	}
	return value.Bytes()
}

func PointsToBytes(points []Point) []byte {
	var content []byte
	for _, point := range points {
		content = append(content, point.Bytes()...)
	}
	return content
}

func ConvertPublicKeysToPoints(publicKeys []*ecdsa.PublicKey) []Point {
	points := make([]Point, len(publicKeys))
	for i, key := range publicKeys {
		points[i] = Point{key.X, key.Y}
	}
	return points
}

func BuffToInt(buff []byte) *big.Int {
	bn := new(big.Int)
	bn.SetBytes(buff)
	return bn
}

func CurveHashSupportedCombination(curve func() elliptic.Curve, hasher func() hash.Hash) bool {
	if reflect.ValueOf(curve) == reflect.ValueOf(crypto.S256) {
		refHasher := reflect.ValueOf(hasher)
		if refHasher == reflect.ValueOf(sha3.New224) || refHasher == reflect.ValueOf(sha3.New256) {
			return true
		}
		return false
	}
	return true
}

func MakeSignature(
	curve func() elliptic.Curve,
	hasher func() hash.Hash,
	privateKey *ecdsa.PrivateKey,
	publicKeys []*ecdsa.PublicKey,
	privateKeyPosition int,
	message []byte,
	caseIdentifier []byte,
) (int, *Signature) {

	if !CurveHashSupportedCombination(curve, hasher) {
		return UnsupportedCurveHashCombination, nil
	}

	n := len(publicKeys)
	if n < 2 { // less than two keys doesn't make sense
		return InsufficientNumberOfPublicKeys, nil
	}

	if privateKeyPosition >= n || privateKeyPosition < 0 {
		return PrivateKeyPositionOutOfRange, nil
	}
	if publicKeys[privateKeyPosition].X.Cmp(privateKey.X) != 0 || publicKeys[privateKeyPosition].Y.Cmp(privateKey.Y) != 0 {
		return PrivateKeyNotFitPublic, nil
	}

	curveOID, status1 := GetCurveOID(curve)
	if status1 != Success {
		return status1, nil
	}
	hasherOID, status2 := GetHasherOID(hasher)
	if status2 != Success {
		return status2, nil
	}

	fc := FactoryContext{Curve: curve(), Hasher: hasher}

	for _, pub := range publicKeys {
		if pub.Curve != fc.Curve {
			return UnexpectedCurveType, nil
		}
	}

	H1 := fc.getSignatureDigest
	H2 := fc.HashPublicKeysIntoPoint

	params := fc.Curve.Params()
	q := params.N                    // curve order
	G := Point{params.Gx, params.Gy} // curve generator

	m := fc.MakeDigest(message)
	xπ := privateKey.D.Bytes() // secret multiplier
	π := privateKeyPosition
	L := ConvertPublicKeysToPoints(publicKeys)
	Lb := PointsToBytes(L)

	c := make([][]byte, n)
	s := make([][]byte, n)

	h := H2(L, caseIdentifier)
	if h.x == nil {
		return PointWasNotFound, nil
	}
	y := fc.PointScalarMult(h, xπ)

	u := getRandomBytes(q)
	c[(π+1)%n] = H1(Lb, y, m, fc.PointScalarMult(G, u), fc.PointScalarMult(h, u))

	var Gs, Lc, hs, yc Point

	for p := 1; p < n; p++ {
		i := (π + p) % n
		s[i] = getRandomBytes(q)
		Gs = fc.PointScalarMult(G, s[i])
		Lc = fc.PointScalarMult(L[i], c[i])
		hs = fc.PointScalarMult(h, s[i])
		yc = fc.PointScalarMult(y, c[i])
		c[(i+1)%n] = H1(Lb, y, m, fc.PointAdd(Gs, Lc), fc.PointAdd(hs, yc))
	}

	s[π] = new(big.Int).Mod(new(big.Int).Sub(BuffToInt(u), new(big.Int).Mul(BuffToInt(xπ), BuffToInt(c[π]))), q).Bytes()

	sign := Signature{
		Name:       Origin + " Signature",
		Version:    SignatureVersion,
		CurveOID:   curveOID,
		HasherOID:  hasherOID,
		KeyImage:   PointData{X: y.x.Bytes(), Y: y.y.Bytes()},
		Checksum:   c[0],
		Signatures: s,
	}

	return Success, &sign
}

func Create(
	curve func() elliptic.Curve,
	hasher func() hash.Hash,
	privateKey *ecdsa.PrivateKey,
	publicKeys []*ecdsa.PublicKey,
	message []byte,
	caseIdentifier []byte,
) (int, *Signature) {

	var privateKeyPosition = -1

	for i, pub := range publicKeys {
		if pub.X.Cmp(privateKey.X) == 0 && pub.Y.Cmp(privateKey.Y) == 0 {
			privateKeyPosition = i
			break
		}
	}
	if privateKeyPosition == -1 {
		return PrivateKeyNotFoundAmongPublicKeys, nil
	}
	return MakeSignature(curve, hasher, privateKey, publicKeys, privateKeyPosition, message, caseIdentifier)
}

func Verify(sign *Signature, publicKeys []*ecdsa.PublicKey, message []byte, caseIdentifier []byte) int {
	var z1, z2 Point

	n := len(publicKeys)
	if len(sign.Signatures) != n {
		return IncorrectNumberOfSignatures
	}

	curve, success1 := GetCurve(sign.CurveOID)
	if !success1 {
		return OIDCurveNotFound
	}
	hasher, success2 := GetHasher(sign.HasherOID)
	if !success2 {
		return OIDHasherNotFound
	}
	if !CurveHashSupportedCombination(curve, hasher) {
		return UnsupportedCurveHashCombination
	}

	fc := FactoryContext{Curve: curve(), Hasher: hasher}

	for _, pub := range publicKeys {
		if pub.Curve != fc.Curve {
			return UnexpectedCurveType
		}
	}

	kx, ky := BuffToInt(sign.KeyImage.X), BuffToInt(sign.KeyImage.Y)
	if !fc.Curve.IsOnCurve(kx, ky) {
		return InvalidKeyImage
	}

	y := Point{kx, ky}

	H1 := fc.getSignatureDigest
	H2 := fc.HashPublicKeysIntoPoint

	params := fc.Curve.Params()
	G := Point{params.Gx, params.Gy}

	m := fc.MakeDigest(message)
	L := ConvertPublicKeysToPoints(publicKeys)
	Lb := PointsToBytes(L)

	c := make([][]byte, n)
	c[0] = sign.Checksum
	s := sign.Signatures
	h := H2(L, caseIdentifier)
	if h.x == nil {
		return PointWasNotFound
	}

	for i := 0; i < n; i++ {
		z1 = fc.PointAdd(fc.PointScalarMult(G, s[i]), fc.PointScalarMult(L[i], c[i]))
		z2 = fc.PointAdd(fc.PointScalarMult(h, s[i]), fc.PointScalarMult(y, c[i]))
		if i < n-1 {
			c[i+1] = H1(Lb, y, m, z1, z2)
		} else {
			if bytes.Equal(sign.Checksum, H1(Lb, y, m, z1, z2)) {
				return Success
			}
		}
	}
	return IncorrectChecksum
}

func main() {
	// 选择测试用的曲线和哈希
	curveFn := brainpool.P256r1
	hasherFn := sha3.New256
	curve := curveFn()

	// 测试的环大小列表
	sizes := []int{10, 50, 100}
	iterations := 10 // 每个大小重复次数取平均

	fmt.Printf("环大小\t签名平均耗时(ms)\t验证平均耗时(ms)\n")
	fmt.Println("---------------------------------------------")

	for _, n := range sizes {
		// 生成 n 个公私钥对
		privKeys := make([]*ecdsa.PrivateKey, n)
		pubKeys := make([]*ecdsa.PublicKey, n)
		for i := 0; i < n; i++ {
			priv, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				panic(err)
			}
			privKeys[i] = priv
			pubKeys[i] = &priv.PublicKey
		}

		// 签名者索引： (n+1)/2 整数除法
		signerIdx := (n + 1) / 2
		// 确保索引在有效范围内
		if signerIdx >= n {
			signerIdx = n - 1
		}
		privateKey := privKeys[signerIdx]

		// 准备消息和 caseIdentifier
		message := []byte("test message for ring signature")
		caseID := make([]byte, 32)
		rand.Read(caseID)

		var totalSignTime, totalVerifyTime time.Duration

		for iter := 0; iter < iterations; iter++ {
			// 签名
			start := time.Now()
			code, sig := MakeSignature(curveFn, hasherFn, privateKey, pubKeys, signerIdx, message, caseID)
			if code != Success {
				panic(fmt.Sprintf("签名失败, code=%d", code))
			}
			signDuration := time.Since(start)
			totalSignTime += signDuration

			// 验证
			start = time.Now()
			verifyCode := Verify(sig, pubKeys, message, caseID)
			verifyDuration := time.Since(start)
			totalVerifyTime += verifyDuration

			if verifyCode != Success {
				panic(fmt.Sprintf("验证失败, code=%d", verifyCode))
			}
		}

		avgSign := totalSignTime.Seconds() * 1000 / float64(iterations) // 毫秒
		avgVerify := totalVerifyTime.Seconds() * 1000 / float64(iterations)

		fmt.Printf("%d\t\t%.3f\t\t\t%.3f\n", n, avgSign, avgVerify)
	}
}
