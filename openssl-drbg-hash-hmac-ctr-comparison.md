# OpenSSL DRBG 三算法对比分析 (Hash_DRBG / HMAC_DRBG / CTR_DRBG)

## 源码位置

| DRBG 类型 | 文件 | NIST 章节 |
|-----------|------|-----------|
| Hash_DRBG | `providers/implementations/rands/drbg_hash.c` | SP 800-90A §10.1.1 |
| HMAC_DRBG | `providers/implementations/rands/drbg_hmac.c` | SP 800-90A §10.1.2 |
| CTR_DRBG  | `providers/implementations/rands/drbg_ctr.c`  | SP 800-90A §10.2 |

公共基础设施：`drbg.c`（状态管理、reseed 调度）+ `drbg_local.h`（数据结构定义）

## 一、算法结构对比

### 1. 底层密码原语

| | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|---|---|---|---|
| **密码原语** | 裸 Hash 函数 (SHA-256/384/512) | HMAC (Hash + 密钥 K) | AES (ECB + CTR 模式) |
| **安全模型** | Hash 抗碰撞性 + 单向性 | HMAC 的 PRF 安全性 | 分组密码的 PRP/PRF 安全性 |
| **OpenSSL API** | `EVP_Digest*` (EVP_MD) | `EVP_MAC*` (EVP_MAC) | `EVP_Cipher*` (EVP_CIPHER) |

**底层安全性基础不同：**
- Hash_DRBG 依赖 hash 函数的单向性和抗碰撞性
- HMAC_DRBG 依赖 HMAC 作为伪随机函数 (PRF) 的安全性——**即使底层 hash 的抗碰撞性被削弱，HMAC 仍然可以保持 PRF 安全**（这也是 TLS 1.3 中 HMAC 被广泛使用的原因）
- CTR_DRBG 依赖 AES 作为伪随机置换 (PRP) 的安全性——**AES 有着最长的密码分析历史，硬件加速最广泛**

### 2. 内部状态对比

```
Hash_DRBG:                HMAC_DRBG:               CTR_DRBG:
┌──────────┐             ┌──────────┐             ┌──────────┐
│   V      │ seedlen     │   K      │ blocklen    │   K      │ keylen (16/24/32)
│   C      │ seedlen     │   V      │ blocklen    │   V      │ 16 bytes (counter)
│  vtmp    │ seedlen     └──────────┘             │  KX      │ keylen+16 (df tmp)
└──────────┘                                      │ bltmp    │ 16 (partial block)
  seedlen = 440 or 888 bits                       │ ctx_ecb  │ for K,V update
  (55 or 111 bytes)                               │ ctx_ctr  │ for generation
                                                  │ ctx_df   │ for derivation
                                                  │ use_df   │ flag
                                                  └──────────┘
```

| 维度 | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|------|-----------|-----------|----------|
| 状态大小 | 111 bytes × 3 | 64 bytes × 2 | ~152 bytes + 3 cipher ctx |
| 状态复杂度 | 中 | **最低** | 高 |
| seedlen | 55/111 bytes | = blocklen (32/48/64) | = keylen + 16 |
| 内部状态清零字段 | V, C, vtmp | K, V | K, V, KX, bltmp |

### 3. 核心操作的不同机制

#### Instantiate（初始化）

```
Hash_DRBG:                        HMAC_DRBG:                  CTR_DRBG:
1. V = Hash_df(ent||nonce||pers)  1. K = 0x00...             1. K=0, V=0
2. C = Hash_df(0x00||V)           2. V = 0x01...             2. inc_128(V)
                                  3. Update(ent||nonce||pers) 3. Update(ent||nonce||pers)
                                                                 (通过 ctr_df 或 XOR)
```

**关键差异：**
- Hash_DRBG 使用 `Hash_df`（基于 hash 的派生函数）将熵混合到状态中。`Hash_df` 本身是一个迭代 hash 构造（counter || num_bits || seed），需要额外开销。
- HMAC_DRBG 直接使用 `Update` 过程——将熵直接输入到 HMAC 更新中，无需专门的派生函数。
- CTR_DRBG 有两种模式：**有 df**（默认，使用基于 AES-CBC-MAC 的 BCC 派生函数）和 **无 df**（直接 XOR 入 K/V，但受限于固定 seedlen 输入）。

#### Update / Reseed

```
Hash_DRBG:                        HMAC_DRBG:                  CTR_DRBG (with df):
1. V = Hash_df(0x01||V||ent||ad)  1. K = HMAC(K, V||0x00    1. inc_128(V)
2. C = Hash_df(0x00||V)               ||ent||ad)             2. K,V = AES_ECB(inc(V), K)
                                 2. V = HMAC(K, V)           3. derived = BCC_df(ent||ad)
                                 3. K = HMAC(K, V||0x01      4. K^= derived_K
                                       ||ent||ad)            5. V^= derived_V
                                 4. V = HMAC(K, V)
```

**关键差异：**
- HMAC_DRBG 的 Update 最简洁：纯 HMAC 操作，流程清晰，只需两次 `do_hmac` 调用。
- Hash_DRBG 需要 `Hash_df`（完整 hash 派生），开销较大。
- CTR_DRBG 使用 AES ECB 模式更新 K/V，然后通过 BCC 函数处理输入。

#### Generate（生成随机数）

```
Hash_DRBG:                        HMAC_DRBG:                  CTR_DRBG:
1. if adin:                       1. if adin:                 1. if adin:
   V += Hash(0x02||V||adin)          Update(adin)               Update(adin)
2. data = V                       2. while len < req:         2. inc_128(V)
3. while len < req:                   V = HMAC(K, V)          3. while len < req:
     W += Hash(data)                   temp += V                  out += AES_CTR(K, V)
     data += 1                    3. Update(adin)             4. Update(adin)
4. V = V+Hash(0x03||V)+C+counter   4. counter++
                                  5. counter++
```

**关键差异：**
- Hash_DRBG 的 Generate 用了一个巧妙的技巧：`data = V; data += 1` 循环，每次 hash `data`（递增计数器），而不是反复更新 V。这样可以避免对 V 的串行依赖。
- HMAC_DRBG 的 Generate **必须串行**：每次 `V = HMAC(K, V)` 是一个链式依赖，不能并行化。
- CTR_DRBG 的 Generate **可以并行化**：CTR 模式的计数器 `V` 可以预计算，AES 加密块之间没有依赖关系（但 OpenSSL 实现是串行的）。

## 二、Derivation Function (df) 的作用

这是 CTR_DRBG 独有的概念，也是理解 CTR_DRBG 复杂性的关键。

### 什么情况下需要 df？

```
       熵源                       熵源
        │                          │
        ▼                          ▼
   ┌─────────┐               ┌─────────────┐
   │ CTR_DRBG │  seedlen     │   CTR_DRBG   │
   │  (no df) │ ◄────────── │   (with df)  │
   └─────────┘  固定长度     └─────────────┘
        ▲                        ▲        ▲
        │                        │        │
   必须恰好 seedlen          任意长度  任意长度
   不需要 nonce             需要 nonce 需要 nonce
```

| | CTR_DRBG (no df) | CTR_DRBG (with df) |
|---|---|---|
| 熵输入长度 | **必须恰好 = seedlen** | **任意长度** |
| 是否支持 nonce | 否 | 是 |
| 输入处理 | 直接 XOR 入 K/V | BCC_df 派生后再 XOR |
| FIPS 兼容 | 否（不符合 SP800-90Ar1） | 是 |

### BCC (Block Cipher-based CBC-MAC) 派生函数

```
ctr_df(entropy || nonce || pers):
  1. 构造 BCC 初始块: 0x00000000 || 0x00000001 || 0x00000002
  2. 构造输入头: L(4 bytes) || N(4 bytes) = (total_len) || (keylen + 16)
  3. BCC 迭代处理 输入头 || entropy || nonce || pers || 0x80
  4. BCC 最终输出 = KX (keylen + 16 bytes)
  5. 使用固定密钥 (0x000102...1f) 的 AES-ECB 加密 KX
  6. 派生结果 = AES_ECB(KX_keylen) || AES_ECB(KX+keylen) || AES_ECB(KX+2*keylen)
```

CTR_DRBG 的 df 使用**固定已知密钥**的 AES-ECB 进行派生。这个设计把"任意长度的熵输入"压缩到固定长度 seedlen，同时做了密码学混合（CBC-MAC 的安全性）。

### Hash_DRBG 的等效机制：Hash_df

```
Hash_df(inbyte, in1, in2, in3, seedlen):
  counter = 1
  while need_more:
    result += Hash(counter || num_bits || [inbyte] || in1 || in2 || in3)
    counter++
```

Hash_df 本身就是一个基于 hash 的 KDF，因此 Hash_DRBG 天然支持任意长度的输入。

### HMAC_DRBG：无需专门 df

HMAC_DRBG 的 `Update` 函数本身就是最强的"派生函数"——它通过两次 HMAC（`inbyte=0x00` 和 `inbyte=0x01`）来混合所有输入数据，不需要额外设计 df。这是 HMAC_DRBG 的一个结构优势。

**对比总结：**

| | Hash_DRBG | HMAC_DRBG | CTR_DRBG (with df) |
|---|---|---|---|
| 输入处理 | Hash_df (额外开销) | Update (内建) | BCC_df (额外开销) |
| df 安全性基础 | Hash 抗碰撞 | HMAC-PRF | AES-CBC-MAC |
| 是否需要单独 df | 是 (Hash_df) | 否（Update 本身就是） | 是（BCC_df） |

## 三、安全性对比

### 1. 前向安全性 (Forward Secrecy / Backtracking Resistance)

所有三种 DRBG 都**不具备完全的前向安全性**。

原因：Generate 操作后状态更新是可逆推导的（`Update(adin)` 被应用在 Generate 之后），如果攻击者能获取当前状态，他可以：
- 恢复上一轮 Generate 之前的 K/V（通过逆推 Update 过程）
- 但**恢复不了上一轮的输出**（输出由 `V = HMAC(K,V)` 或 `Hash(data)` 或 `AES_CTR(K,V)` 的**之前状态**决定，且 hash/AES 是单向的）

**SP 800-90A 对三种 DRBG 的前向安全性评级相同**——都不具备完全的前向安全。需要前向安全的应用应使用 prediction resistance 模式（每次 generate 前强制 reseed）。

### 2. 后向安全性 (Backward Secrecy / Prediction Resistance)

三种 DRBG 都具备：如果你知道当前状态，你**可以**预测未来的输出。但如果发生 reseed（注入新熵），后续输出就从当前状态出发走向不可预测的方向。

### 3. 侧信道抗性

| 攻击向量 | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|---------|-----------|-----------|----------|
| **Cache-timing** | Hash (SHA-2) 的软件实现有查表操作，可能有 cache 侧信道 | HMAC 内的 Hash 同样有查表 | AES 软件实现（T-table）有严重的 cache 侧信道；但 AES-NI 硬件指令完全免除此问题 |
| **AES-NI 加速** | N/A | N/A | **硬件加速**，恒定时间执行 |
| **控制流复杂度** | 中等（Hash_df 有循环和条件分支） | **最低**（Update 和 Generate 逻辑最简单） | 高（df 分支、BCC 循环、CTR 溢出处理） |
| **审计复杂度** | 中等 | **最低**（代码最少） | 高（约 750 行，三种 cipher ctx，两种模式） |

**HMAC_DRBG 在侧信道方面有理论优势**：代码逻辑最简单（约 430 行），状态最小（仅 K 和 V），没有 df 的复杂控制流。

**CTR_DRBG 在硬件加速平台上有优势**：AES-NI 提供恒定时间执行，完全消除 cache-timing 侧信道。

### 4. 密码学安全性强度

按照 SP 800-57 Part 1 Rev 4 的规定，三种 DRBG 的安全强度由底层原语决定：

| 底层原语 | Hash_DRBG 强度 | HMAC_DRBG 强度 | CTR_DRBG 强度 |
|---------|---------------|---------------|--------------|
| SHA-256 / AES-128 | 128 bits* | 256 bits | 128 bits |
| SHA-384 / AES-192 | 192 bits | 192 bits | 192 bits |
| SHA-512 / AES-256 | 256 bits | 256 bits | 256 bits |

> *注：Hash_DRBG SHA-256 的 seedlen 使用 small seedlen (440 bits = 55 bytes)，导致安全强度为 128 bits。使用 large seedlen (888 bits) 可以达到 256 bits，但需要 blocklen > 256 bits（即 SHA-512）。

**关键观察：HMAC_DRBG with SHA-256 就达到了 256-bit 安全强度**，而 Hash_DRBG 需要 SHA-512 才能达到 256-bit。这是因为 HMAC 结构的密钥化特性允许同样的 hash 输出长度提供更高的安全强度。

### 5. 已知密码分析

| 攻击 | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|------|-----------|-----------|----------|
| SHA-1 碰撞 (已过时) | 受影响（已弃用 SHA-1） | 受影响小（HMAC 不依赖抗碰撞性） | N/A |
| 长度扩展攻击 | 受影响（Merkle-Damgård hash 如 SHA-256） | **不受影响**（HMAC 结构天然防长度扩展） | N/A |
| 密钥碰撞 (related-key) | N/A | 需要 HMAC key = 0x00... 时为全零密钥——一个弱密钥场景 | AES 已知密钥调度有 related-key 攻击，但与 DRBG 使用场景无关 |
| 量子计算威胁 | Grover 算法将 hash 安全性减半 | 同左 | Grover 算法将 AES-256 降为 128-bit |

## 四、性能对比

### 每生成 blocklen 字节的计算量

| | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|---|---|---|---|
| Hash/AES 调用 | 1 × Hash | 1 × HMAC (= 2 × Hash) | 1 × AES (CTR) |
| 额外开销 | data += 1 (大数加法) | 无 | inc_128 (计数器自增) |
| Generate 后 Update | V = V+Hash(0x03\|V)+C+counter (= 2 × Hash + 2 × 大数加法) | Update(adin/pad) (= 1-2 × HMAC) | Update(adin/pad) (= 1 × AES-ECB 更新 K/V) |
| **每轮总开销** | ~3 × Hash | ~6 × Hash | ~2 × AES |

### 实际吞吐量（相对估计）

```
CTR_DRBG (AES-NI)  >  Hash_DRBG  >  HMAC_DRBG
   (硬件加速)          (1x Hash)    (2x Hash per HMAC)
```

- **CTR_DRBG with AES-NI**：最快。AES-NI 硬件指令可以在 1-2 个周期内完成一轮 AES 加密，远超软件 hash。
- **Hash_DRBG**：中等。一次 hash 调用即可生成一个 block，且更新过程相对轻量。
- **HMAC_DRBG**：理论上最慢（每轮需要 2 次 hash），但对于绝大多数应用场景，这个差异可以忽略不计（DRBG 不是性能热点）。

### 初始化开销

| | Hash_DRBG | HMAC_DRBG | CTR_DRBG |
|---|---|---|---|
| Instantiate | Hash_df (迭代 hash) | 2 × HMAC (通过 Update) | BCC_df + AES-ECB 更新 |
| 一次 instantiate 的 hash 调用数 | ~2N/B + 1 次 | 4 次 | 2 次 AES-ECB |
| Reseed | Hash_df + Hash_df(0x00) | Update (= 2-4 × HMAC) | BCC_df + AES-ECB |

HMAC_DRBG 的 instantiate/reseed 是整个 DRBG 中步骤最少的。

## 五、特殊设计考量

### Hash_DRBG 的 seedlen 问题

Hash_DRBG 存在一个特殊的设计参数：seedlen 可以是 440 bits 或 888 bits（SP 800-90A Table 2）。

```
if (hash_blocklen > MAX_BLOCKLEN_USING_SMALL_SEEDLEN)  // > 32 bytes
    seedlen = HASH_PRNG_MAX_SEEDLEN;    // 888 bits = 111 bytes (SHA-384/512)
else
    seedlen = HASH_PRNG_SMALL_SEEDLEN;  // 440 bits =  55 bytes (SHA-256)
```

使用 small seedlen (SHA-256) 时，安全强度被限制在 128 bits。这是因为 440-bit seedlen 对 256-bit hash 的安全性冗余不够多。

### CTR_DRBG 的 df vs no-df 模式

CTR_DRBG 是唯一支持**无 df 模式**的 DRBG：

```c
ctr->use_df = 1;  // 默认启用 df（FIPS 兼容）
```

无 df 模式在 OpenSSL 中主要出于**历史兼容**原因保留。它有以下特点：
- 输入长度必须精确等于 seedlen（`keylen + 16`）
- 不消耗 nonce
- 不符合 FIPS 140 要求

有 df 模式下，min_entropylen / min_noncelen 都为 0（除非 keylen > 0），意味着在理论上可以处理任意长度（但实际 DRBG 框架会设置合理的下限）。

### HMAC_DRBG 的"重入"安全性

HMAC_DRBG 的 Generate 函数中，如果 `additional_input != NULL`，会在**前后各调用一次** `Update(adin)`：

```
Generate:
  1. Update(adin)       ← 前注入
  2. while < outlen: V = HMAC(K,V); temp += V
  3. Update(adin)       ← 后注入
```

这个"双重混合"意味着即使 adin 是攻击者控制的数据，也不会破坏 DRBG 状态：
- 前注入让 adin 影响本次输出
- 后注入保证 adin 也影响到下次输出的状态

Hash_DRBG 和 CTR_DRBG 也有类似的保护机制，但实现方式不同。

## 六、选择建议

```
场景                                 推荐
────────────────────────────────────────────
FIPS 140-3 合规                    任何（都符合）
最大化吞吐量 (高性能服务器)           CTR_DRBG (AES-NI)
最小化代码/SRAM (嵌入式/安全元件)     HMAC_DRBG (状态最简)
最简实现/审计友好                    HMAC_DRBG (代码最少、逻辑最直)
侧信道抗性 (无 AES-NI)              HMAC_DRBG (控制流最简)
侧信道抗性 (有 AES-NI)              CTR_DRBG (恒定时间硬件)
抗 hash 密码分析退化                 HMAC_DRBG (不依赖抗碰撞性)
软件实现性能 (无 AES-NI)             Hash_DRBG (1x Hash vs 2x Hash)
与 TLS 1.3 堆栈共用代码              HMAC_DRBG (TLS 1.3 大量使用 HMAC)
CTR_DRBG AES-256 → 256-bit          Hash_DRBG SHA-512 → 256-bit
低安全需求 (128-bit)                Hash_DRBG SHA-256 → 128-bit
高安全需求 (256-bit, 单 hash)       HMAC_DRBG SHA-256 → 256-bit
```

### OpenSSL 的默认选择（FIPS 模块）

OpenSSL 3.x FIPS 模块中：
- **主 DRBG (master)**: CTR_DRBG with AES-256-CTR + df
- **公共 DRBG (public)**: 继承自 master
- **私有 DRBG (private)**: 继承自 master

选择 CTR_DRBG 作为主 DRBG 的理由：AES-NI 硬件加速提供最佳吞吐量，同时满足 FIPS 140-3 要求。

## 七、总结

```
                  Hash_DRBG           HMAC_DRBG           CTR_DRBG
┌─────────────┬─────────────────┬─────────────────┬─────────────────┐
│ 底层原语     │ 裸 Hash          │ HMAC(Hash)       │ AES(ECB+CTR)    │
│ 代码复杂度   │ 中 (~530行)      │ 低 (~430行)      │ 高 (~750行)     │
│ 状态大小     │ ~333 bytes       │ ~128 bytes       │ ~152+ctx bytes  │
│ 状态元素     │ V, C, vtmp       │ K, V             │ K, V, KX, bltmp │
│ 派生函数     │ Hash_df (独立)   │ Update (内建)    │ BCC_df (独立)   │
│ df/无df模式  │ 仅 df            │ N/A (总是"类似df")│ 支持 df/无df    │
│ 每轮计算量   │ ~3 × Hash       │ ~6 × Hash        │ ~2 × AES        │
│ 硬件加速     │ SHA-NI (有限)    │ SHA-NI (有限)    │ AES-NI (广泛)   │
│ 最佳吞吐量   │ 中               │ 低               │ 高              │
│ SHA-256→256bit│ 否 (需SHA-512)  │ 是               │ N/A (AES-256)   │
│ 侧信道(无HW) │ 中               │ 较好             │ 较差(查表)      │
│ 侧信道(有HW) │ 中               │ 中               │ 最优(constant)  │
│ 防长度扩展   │ 否               │ 是(HMAC结构)     │ N/A (PRP)       │
│ FIPS合规     │ 是               │ 是               │ 是(with df)     │
│ 最佳用途     │ 平衡选择          │ 嵌入式/审计/安全 │ 高性能服务器     │
└─────────────┴─────────────────┴─────────────────┴─────────────────┘
```

**一句话总结三种 DRBG 的本质区别：**

- **Hash_DRBG**：用"递增的数据 + hash"来生成随机数，状态更新依赖于 `V = V + Hash + C + counter` 的大数运算
- **HMAC_DRBG**：用"带密钥的 hash"来生成随机数，状态更新是纯粹的 `K = HMAC(K, ...) && V = HMAC(K, V)`
- **CTR_DRBG**：用"分组密码的 CTR 模式"来生成随机数，状态更新依赖 AES-ECB 的 PRP 性质

在密码学安全性上，三者都在 NIST SP 800-90A 框架下被证明是安全的。实际选择更多取决于部署环境的工程约束（硬件能力、代码复杂度容忍度、性能需求）。
