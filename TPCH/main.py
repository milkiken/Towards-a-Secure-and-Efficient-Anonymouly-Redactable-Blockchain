from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, G2, GT, pair
from ac17 import AC17CPABE
from charm.toolbox.ABEnc import ABEnc
import string
from hashlib import sha256
import time
import random
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Util.number import inverse
import binascii
from fractions import gcd
import os
import pickle

from TCH import TCH_Combine, TCH_Hash, TCH_KGen, TCH_ParAdapt_TPCH, TCH_setup, param
from BLS import BLS01

# ---------- helper functions ----------
def to_bytes(n, length, byteorder='big'):
    if byteorder != 'big':
        raise NotImplementedError("Only big-endian is supported")
    h = '%x' % n
    if len(h) % 2:
        h = '0' + h
    s = h.decode('hex')
    if len(s) < length:
        s = '\x00' * (length - len(s)) + s
    elif len(s) > length:
        raise ValueError("Integer too large for given length")
    return s

# ---------- global variables ----------
sig_params = {}
group = None

# ---------- single authority setup ----------
def Setup(N):
    pairing_group = PairingGroup('MNT224')
    cpabe = AC17CPABE(pairing_group, 2)
    bls = BLS01(pairing_group)
    (pk, msk) = cpabe.setup()
    g = pk['g']
    h = pk['h']
    alpha = cpabe.group.random(ZR)
    beta = cpabe.group.random(ZR)
    g_beta = g ** beta
    h_1_alpha = h ** (1/alpha)
    h_beta_alpha = h ** (beta/alpha)
    beta_alpha = beta / alpha
    sig_params = {'g_beta':g_beta, 'h_1_alpha':h_1_alpha, 'h_beta_alpha':h_beta_alpha, 'beta_alpha':beta_alpha}
    attr_list = [str(i) for i in range(N)]
    (sk_unshared, pk1) = TCH_setup(param)
    sk_shared = TCH_KGen(param, sk_unshared, pk1)
    return cpabe, bls, pk, msk, pairing_group, attr_list, sig_params, sk_unshared, pk1, sk_shared

def SetupTwo(N1, N2):
    """
    Generate two completely independent attribute authorities.
    Returns cpabe, pk, msk, attr_list for each, plus shared BLS and TCH.
    """
    # Authority 1
    pairing_group1 = PairingGroup('MNT224')
    cpabe1 = AC17CPABE(pairing_group1, 2)
    (pk1, msk1) = cpabe1.setup()
    attr_list1 = [str(i) for i in range(N1)]

    # Authority 2
    pairing_group2 = PairingGroup('MNT224')
    cpabe2 = AC17CPABE(pairing_group2, 2)
    (pk2, msk2) = cpabe2.setup()
    attr_list2 = [str(N1 + i) for i in range(N2)]

    # Shared BLS and TCH (they do not depend on attributes)
    bls = BLS01(pairing_group1)
    (sk_unshared, pk_tch) = TCH_setup(param)
    sk_shared = TCH_KGen(param, sk_unshared, pk_tch)

    return (cpabe1, pk1, msk1, attr_list1,
            cpabe2, pk2, msk2, attr_list2,
            bls, pk_tch, sk_unshared, sk_shared)

# ---------- IBS key generation ----------
def KeyGenIBS(bls, id):
    (public_key, secret_key) = bls.keygen()
    signature_id = bls.sign(secret_key['x'], id)
    return public_key, secret_key, signature_id

# ---------- single authority ABE key generation ----------
def KeyGenABE(bls, public_key, signature, messages, cpabe, pk, msk, attr_list):
    if bls.verify(public_key, signature, messages) == False:
        return False
    key = cpabe.keygen(pk, msk, attr_list)
    return key

def KeyGenABE_Two(cpabe1, pk1, msk1, attr_list1,
                  cpabe2, pk2, msk2, attr_list2,
                  bls, public_key, signature_id, id):
    """
    User requests keys from both authorities and receives two key shares.
    """
    if not bls.verify(public_key, signature_id, id):
        return None, None
    key1 = cpabe1.keygen(pk1, msk1, attr_list1)
    key2 = cpabe2.keygen(pk2, msk2, attr_list2)
    return key1, key2

def KeyGenCH():
    rsaKey = RSA.generate(2048)
    return rsaKey

def H4(cpabe, m):
    group = cpabe.get_group_obj()
    s1 = group.hash(m+"1", ZR)
    s2 = group.hash(m+"2", ZR)
    return {'s1':s1, 's2':s2}

def Hash(pk1,cpabe,pk,ct_msg, h_msg, policy_str,key, sig_params, bls, secret_key):
    h=pk['h']
    g = pk['g']
    group = cpabe.get_group_obj()
    etd_rsaKey = RSA.generate(2048)
    while (gcd(pk1['n'], etd_rsaKey.n) != 1):
        etd_rsaKey = RSA.generate(2048)
    phiN2 = (etd_rsaKey.p-1) * (etd_rsaKey.q-1)
    d2 = inverse(etd_rsaKey.e, phiN2)
    r2 = random.getrandbits(1024)
    m = int(h_msg.encode('hex'), 16)
    temp_hmsg = m + pk1['n'] + etd_rsaKey.n
    h2 = int(sha256(str(temp_hmsg).encode()).digest().encode("hex"), 16) * pow(r2, etd_rsaKey.e, etd_rsaKey.n) % etd_rsaKey.n
    h1,r1 = TCH_Hash(pk1,temp_hmsg)
    rPrime = [r1, r2]
    hPrime = [h1, h2]
    r = random.getrandbits(64)
    aesKey = b'1234567890123456'
    iv = get_random_bytes(16)
    data = to_bytes(d2, 2048, 'big')
    cipher = AES.new(aesKey, AES.MODE_CBC, iv)
    aes_data= cipher.encrypt(data)
    K = aesKey + to_bytes(r, 8, 'big')
    randomness = H4(cpabe, str(r))
    ctxt = cpabe.encrypt(pk, int(K.encode('hex'), 16), randomness, policy_str)
    message = "{}_{}_{}_{}".format(rPrime, hPrime, m, ctxt)
    signature_hash = bls.sign(secret_key['x'], message)
    return ctxt, hPrime, rPrime, etd_rsaKey, aes_data, iv, signature_hash

def Verify(pk1, etd_rsaKey, h_msg, r, h, bls, public_key, signature, ctxt):
    m = int(h_msg.encode('hex'), 16)
    temp_hmsg = m + pk1['n'] + etd_rsaKey.n
    h1Prime = int(sha256(str(temp_hmsg).encode()).digest().encode('hex'), 16) * pow(r[0], pk1['e'], pk1['n']) % pk1['n']
    h2Prime = int(sha256(str(temp_hmsg).encode()).digest().encode('hex'), 16) * pow(r[1], etd_rsaKey.e, etd_rsaKey.n) % etd_rsaKey.n
    messages = "{}_{}_{}_{}".format(r, h, m, ctxt)
    if (h[0] == h1Prime and h[1] == h2Prime and bls.verify(public_key, signature, messages)==True):
        return 1
    else:
        return 0

def Adapt(param,pk1,TCH_r1_shares,sk_unshared,cpabe,pk, ctxt, aes_data, iv, h_msg, h_msgPrime, r, key, etd_rsaKey, h_rsa, policy_str, bls, secret_key):
    g = pk['g']
    h = pk['h']
    group = cpabe.get_group_obj()
    data = cpabe.decrypt(pk, ctxt, key)
    Kprime = to_bytes(int(str(data)), 16+8, 'big')
    Karray = bytearray(Kprime)
    aesKey = Kprime[0:16]
    rPrime = int(Kprime[16:24].encode('hex'), 16)
    randomness = H4(cpabe, str(rPrime))
    ctxtPrime = cpabe.encrypt(pk, int(Kprime.encode('hex'), 16), randomness, policy_str)
    if (ctxtPrime != ctxt):
        print('reencryption check failed')
        return None
    cipher = AES.new(aesKey, AES.MODE_CBC, iv)
    data = cipher.decrypt(aes_data)
    d2 = int(data.encode('hex'), 16)
    m = int(h_msg.encode('hex'), 16)
    mPrime = int(h_msgPrime.encode('hex'), 16)
    temp_hmsg = m + pk1['n'] + etd_rsaKey.n
    temp_hmsgPrime = mPrime + pk1['n'] + etd_rsaKey.n
    x1 = int(sha256(str(temp_hmsg).encode()).digest().encode('hex'), 16)
    x1Prime = int(sha256(str(temp_hmsgPrime).encode()).digest().encode('hex'), 16)
    y1 = x1 * pow(r[0], pk1['e'], pk1['n']) % pk1['n']
    x2 = int(sha256(str(temp_hmsg).encode()).digest().encode('hex'), 16)
    x2Prime = int(sha256(str(temp_hmsgPrime).encode()).digest().encode('hex'), 16)
    y2 = x2 * pow(r[1], etd_rsaKey.e, etd_rsaKey.n) % etd_rsaKey.n
    x1PrimeInv = inverse(x1Prime,pk1['n'])%pk1['n']
    message_base1=y1*x1PrimeInv%pk1['n']
    r1Prime= TCH_Combine(param, pk1, TCH_r1_shares, message_base1)
    r2Prime = pow(y2*inverse(x2Prime,etd_rsaKey.n)%etd_rsaKey.n, etd_rsaKey.d, etd_rsaKey.n)
    h1Prime = x1Prime * pow(r1Prime, pk1['e'], pk1['n']) % pk1['n']
    h2Prime = x2Prime * pow(r2Prime, etd_rsaKey.e, etd_rsaKey.n) % etd_rsaKey.n
    if (h1Prime != h_rsa[0] or h2Prime != h_rsa[1]):
        return None
    rPrime = [r1Prime, r2Prime]
    message = "{}_{}_{}_{}".format(rPrime, h_rsa, m, ctxt)
    signature_adapt = bls.sign(secret_key['x'], message)
    return rPrime, signature_adapt

# ---------- Performance test for two authorities ----------
def test_two_authorities():
    """
    Test performance of two independent authorities with total attributes
    from 10 to 100 in steps of 10 (each authority gets half).
    """
    trials = 10
    total_attr_values = list(range(10, 101, 10))  # 10,20,...,100
    id_str = "user@example.com"
    message = b"test message 123"

    print("Total Attrs   Attr per AA   Encrypt/ms     Decrypt/ms")
    print("--------------------------------------------------------")

    for total in total_attr_values:
        N1 = total // 2
        N2 = total - N1   # ensures sum = total

        (cpabe1, pk1, msk1, attr_list1,
         cpabe2, pk2, msk2, attr_list2,
         bls, pk_tch, sk_unshared, sk_shared) = SetupTwo(N1, N2)

        public_key, secret_key, signature_id = KeyGenIBS(bls, id_str)

        key1, key2 = KeyGenABE_Two(cpabe1, pk1, msk1, attr_list1,
                                   cpabe2, pk2, msk2, attr_list2,
                                   bls, public_key, signature_id, id_str)
        if key1 is None or key2 is None:
            print("BLS verification failed, skipping this size.")
            continue

        # Simple AND policy over all attributes in each authority
        policy_str1 = "(" + " and ".join(attr_list1) + ")"
        policy_str2 = "(" + " and ".join(attr_list2) + ")"

        total_enc = 0.0
        total_dec = 0.0

        for _ in range(trials):
            plaintext = random.getrandbits(128)
	    print(plaintext)

            # Encrypt under authority 1
            start = time.time()
            randomness1 = H4(cpabe1, str(random.getrandbits(64)))
            ctxt1 = cpabe1.encrypt(pk1, plaintext, randomness1, policy_str1)
            enc1 = time.time() - start

            # Encrypt under authority 2
            start = time.time()
            randomness2 = H4(cpabe2, str(random.getrandbits(64)))
            ctxt2 = cpabe2.encrypt(pk2, plaintext, randomness2, policy_str2)
            enc2 = time.time() - start

            total_enc += (enc1 + enc2)

            # Decrypt (reverse order)
            start = time.time()
            dec_plain2 = cpabe2.decrypt(pk2, ctxt2, key2)
            dec_plain1 = cpabe1.decrypt(pk1, ctxt1, key1)
            dec_time = time.time() - start
            total_dec += dec_time
	    print("dec1")
	    print(dec_plain1)
	    print("dec2")
	    print(dec_plain2)

        avg_enc = (total_enc / trials) * 1000   # milliseconds
        avg_dec = (total_dec / trials) * 1000

        print("{:11d} | {:11d} | {:13.3f} | {:13.3f}".format(total, N1, avg_enc, avg_dec))

def main_single_authority():
    # This is the original test code, left unchanged.
    d = 10
    trial = 10
    Test_Setup = True
    Test_KeyGenBLS = True
    Test_KeyGenABE = True
    Test_Hash = True
    Test_Adapt = True
    Test_Verify = True
    Test_All = False

    id ="weiwang@email.com"
    ct_msg = 1034342
    h_msg = b"0123456789"
    h_msgPrime = b"abcdefg"

    (cpabe, bls, pk, msk, pairing_group, attr_list, sig_params, sk_unshared, pk1, sk_shared) = Setup(d)

    if Test_Setup:
        print ('Testing Setup ...')
        k = 10
        f = open('TPCH_setup.txt', 'w+')
        f.write("("+str(k)+",")
        T=0
        Temp=0
        start = 0
        end = 0
        for i in range(trial):
            start = time.time()
            (cpabe, bls, pk, msk, pairing_group, attr_list, sig_params, sk_unshared, pk1, sk_shared) = Setup(d)
            end = time.time()
            Temp=end - start
            T+=Temp
        T=T/trial
        f.write(str(T) + ")\n")
        f.close()

    (public_key, secret_key, signature_id) = KeyGenIBS(bls, id)

    if Test_KeyGenBLS:
        print ('Testing KeyGenBLS ...')
        k = 10
        f = open('TPCH_keygenIBS.txt', 'w+')
        T=0
        Temp=0
        start = 0
        end = 0
        for i in range(trial):
            start = time.time()
            (public_key, secret_key, signature_id) = KeyGenIBS(bls, id)
            end = time.time()
            Temp = (end - start) * 1000
            T+=Temp
        T=T/trial
        f.write(str(T) + "\n")
        f.close()

    key = KeyGenABE(bls, public_key, signature_id, id, cpabe, pk, msk, attr_list)

    if Test_KeyGenABE:
        print ('Testing KeyGenABE ...')
        d=10
        NN = 100
        f = open('TPCH_keygen.txt', 'w+')
        while d <= NN:
            print (d)
            T = 0
            Temp = 0
            start = 0
            end = 0
            attr_list = []
            for i in range(d):
                attr_list.append(str(i))
            for i in range(trial):
                start = time.time()
                key = KeyGenABE(bls, public_key, signature_id, id, cpabe, pk, msk, attr_list)
                end = time.time()
                Temp = (end - start) * 1000
                T += Temp
            T = T / trial
            f.write(str(T) + "\n")
            d += 10
        f.close()

    policy_str=""
    for j in range(d):
        if j!=d-1:
            policy_str = policy_str + "( "+str(2*j) + " and "+ str(2*j+1)+" )" + " OR "
        else:
            policy_str = policy_str + "( " + str(2 * j) + " and " + str(2 * j + 1) + " )"

    ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(pk1,cpabe,pk,ct_msg, h_msg, policy_str,key, sig_params, bls, secret_key)

    (TCH_r1_shares, proofs)= TCH_ParAdapt_TPCH(param,pk1, sk_shared, h_msg, h_msgPrime, r, etd_rsaKey)

    if Test_Hash:
        print ('Testing Hash ...')
        d=10
        NN = 100
        f = open('TPCH_hash.txt', 'w+')
        while d <= NN:
            print (d)
            T = 0
            Temp = 0
            start = 0
            end = 0
            attr_list = []
            for i in range(2*d+1):
                attr_list.append(str(i))
            key = KeyGenABE(bls, public_key, signature_id, id, cpabe, pk, msk, attr_list)
            rsaKey = KeyGenCH()
            policy_str=""
            for j in range(d):
                if j!=d-1:
                    policy_str = policy_str + "( "+str(2*j) + " and "+ str(2*j+1)+" )" + " OR "
                else:
                    policy_str = policy_str + "( " + str(2 * j) + " and " + str(2 * j + 1) + " )"

            for i in range(trial):
                m = None
                start = time.time()
                ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(pk1,cpabe,pk,ct_msg, h_msg, policy_str,key, sig_params, bls, secret_key)
                end = time.time()
                Temp = (end - start) * 1000
                T += Temp
            T = T / trial

            (TCH_r1_shares, proofs)= TCH_ParAdapt_TPCH(param,pk1, sk_shared, h_msg, h_msgPrime, r, etd_rsaKey)
            f.write(str(T) + "\n")
            d += 10
        f.close()

    if (Verify(pk1, etd_rsaKey, h_msg, r, h_rsa, bls, public_key, signature_hash, ctxt) == 1):
        print ("Hash: Successful verification.")
    else:
        print ("Hash: Verification failed.")

    if Test_Verify:
        print ('Testing Verify ...')
        d=10
        NN = 100
        f = open('TPCH_verify.txt', 'w+')
        while d <= NN:
            T = 0
            Temp = 0
            start = 0
            end = 0
            attr_list = []
            for i in range(2*d+1):
                attr_list.append(str(i))
            key = KeyGenABE(bls, public_key, signature_id, id, cpabe, pk, msk, attr_list)
            rsaKey = KeyGenCH()
            policy_str=""
            for j in range(d):
                if j!=d-1:
                    policy_str = policy_str + "( "+str(2*j) + " and "+ str(2*j+1)+" )" + " OR "
                else:
                    policy_str = policy_str + "( " + str(2 * j) + " and " + str(2 * j + 1) + " )"

            ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(pk1,cpabe,pk,ct_msg, h_msg, policy_str,key, sig_params, bls, secret_key)

            (TCH_r1_shares, proofs)= TCH_ParAdapt_TPCH(param,pk1, sk_shared, h_msg, h_msgPrime, r, etd_rsaKey)
            for i in range(trial):
                m_prime = None
                ID_i = None
                start = time.time()
                Verify(pk1, etd_rsaKey, h_msg, r, h_rsa, bls, public_key, signature_hash, ctxt)
                end = time.time()
                Temp = (end - start) * 1000
                T += Temp
            T = T / trial
            f.write(str(T) + "\n")
            d += 10
        f.close()

    _r, signature_adapt = Adapt(param,pk1,TCH_r1_shares,sk_unshared,cpabe,pk, ctxt, aes_data, iv, h_msg, h_msgPrime, r, key, etd_rsaKey, h_rsa, policy_str, bls, secret_key)

    if Test_Adapt:
        print ('Testing Adapt ...')
        d=10
        NN = 100
        f = open('TPCH_adapt.txt', 'w+')
        while d <= NN:
            print (d)
            T = 0
            Temp = 0
            start = 0
            end = 0
            attr_list = []
            for i in range(2*d+1):
                attr_list.append(str(i))
            key = KeyGenABE(bls, public_key, signature_id, id, cpabe, pk, msk, attr_list)
            rsaKey = KeyGenCH()
            policy_str=""
            for j in range(d):
                if j!=d-1:
                    policy_str = policy_str + "( "+str(2*j) + " and "+ str(2*j+1)+" )" + " OR "
                else:
                    policy_str = policy_str + "( " + str(2 * j) + " and " + str(2 * j + 1) + " )"

            ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(pk1,cpabe,pk,ct_msg, h_msg, policy_str,key, sig_params, bls, secret_key)

            (TCH_r1_shares, proofs)= TCH_ParAdapt_TPCH(param,pk1, sk_shared, h_msg, h_msgPrime, r, etd_rsaKey)
            for i in range(trial):
                m_prime = None
                ID_i = None
                start = time.time()
                _r, signature_adapt = Adapt(param,pk1,TCH_r1_shares,sk_unshared,cpabe,pk, ctxt, aes_data, iv, h_msg, h_msgPrime, r, key, etd_rsaKey, h_rsa, policy_str, bls, secret_key)
                end = time.time()
                Temp = (end - start) * 1000
                T += Temp
            T = T / trial
            f.write(str(T) + "\n")
            d += 10
        f.close()

    if (Verify(pk1, etd_rsaKey,h_msgPrime, _r, h_rsa, bls, public_key, signature_adapt, ctxt) == 1):
        print ("Adapt: Successful verification.")
    else:
        print ("Adapt: Verification failed.")

def test_hash_only(attr_count, save_dir="/mnt/d/experiment_data/"):
    """
    Run only Setup, KeyGenIBS, KeyGenABE, Hash and save the resulting
    parameters (including trapdoor r and etd_rsaKey) to a pickle file
    on the Windows D: drive (accessible as /mnt/d/ in WSL).
    """
    # Create directory if not exists
    if not os.path.exists(save_dir):
        os.makedirs(save_dir)

    start_time = time.time()
    # 1. Setup
    (cpabe, bls, pk, msk, pairing_group, attr_list, sig_params,
     sk_unshared, pk1, sk_shared) = Setup(attr_count)

    # 2. KeyGenIBS
    id_str = "weiwang@email.com"
    public_key, secret_key, signature_id = KeyGenIBS(bls, id_str)

    # 3. KeyGenABE
    key = KeyGenABE(bls, public_key, signature_id, id_str,
                    cpabe, pk, msk, attr_list)

    # 4. Build policy string (same as original)
    policy_str = ""
    d = attr_count
    for j in range(d):
        if j != d - 1:
            policy_str += "( " + str(2*j) + " and " + str(2*j+1) + " ) OR "
        else:
            policy_str += "( " + str(2*j) + " and " + str(2*j+1) + " )"

    # 5. Hash
    ct_msg = 1034342
    h_msg = b"0123456789"
    ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(
        pk1, cpabe, pk, ct_msg, h_msg, policy_str,
        key, sig_params, bls, secret_key
    )
    elapsed_ms = (time.time() - start_time) * 1000
    print("attr_count:%d" % attr_count)
    print("%d ms" % elapsed_ms)

    # 6. Save all relevant data to pickle
    data = {
        'etd_rsaKey': etd_rsaKey,
        'r': r,
    }

    filename = os.path.join(save_dir, "hash_data_%d.pkl" % attr_count)
    with open(filename, 'wb') as f:
        pickle.dump(data, f)
    return data

def test_hash_msg_size(attr_count, msg_size_kb, trials=1, save_dir=None):
    """
    Measure Hash time for different message sizes (1 MB, 10 MB, etc.)
    - attr_count: number of attributes for Setup/KeyGen
    - msg_size_mb: size of h_msg in Megabytes
    - trials: number of iterations to average
    - save_dir: optional directory to save trapdoor (not used here)
    """
    setup_begin_time = time.time()
    # 1. Setup
    (cpabe, bls, pk, msk, pairing_group, attr_list, sig_params,
     sk_unshared, pk1, sk_shared) = Setup(attr_count)

    # 2. KeyGenIBS
    id_str = "weiwang@email.com"
    public_key, secret_key, signature_id = KeyGenIBS(bls, id_str)

    # 3. KeyGenABE
    key = KeyGenABE(bls, public_key, signature_id, id_str,
                    cpabe, pk, msk, attr_list)

    # 4. Build policy string (same as original)
    policy_str = ""
    d = attr_count
    for j in range(d):
        if j != d - 1:
            policy_str += "( " + str(2*j) + " and " + str(2*j+1) + " ) OR "
        else:
            policy_str += "( " + str(2*j) + " and " + str(2*j+1) + " )"

    # 5. Generate random message of given size
    msg_size_bytes = msg_size_kb * 1024
    # In Python 2, os.urandom returns str (bytes)
    h_msg = os.urandom(msg_size_bytes)
    ct_msg = 1034342  # unused
    setup_end_time = time.time()
    setup_time = setup_end_time - setup_begin_time

    total_time = 0.0
    for i in range(trials):
        start = time.time()
        ctxt, h_rsa, r, etd_rsaKey, aes_data, iv, signature_hash = Hash(
            pk1, cpabe, pk, ct_msg, h_msg, policy_str,
            key, sig_params, bls, secret_key
        )
        end = time.time()
        total_time += (end - start) * 1000  # ms

    avg_time = total_time / trials
    final_time = setup_time + avg_time
    print("attr_count: %d, msg_size: %d KB, avg Hash time: %.2f ms" % (
        attr_count, msg_size_kb, final_time))

    # Optionally save trapdoor (not needed for performance test)
    return avg_time

if __name__ == "__main__":
    RUN_HASH_ONLY = False
    RUN_MSG_SIZE_TEST = True
    RUN_TWO_AUTHORITY = False

    if RUN_MSG_SIZE_TEST:
        attr_list = range(10, 101, 10)
        msg_sizes = [500]   # KB
        for attr in attr_list:
            for sz in msg_sizes:
                test_hash_msg_size(attr, sz, trials=1)
    elif RUN_HASH_ONLY:
        for attr in range(10, 101, 10):
            test_hash_only(attr)
    elif RUN_TWO_AUTHORITY:
        test_two_authorities()
    else:
        main_single_authority()
