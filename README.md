# Differential Trust: Dynamic Multi-Authority Anonymous Credentials with Epoch-Weighted Updates

<!-- 徽章区域：一眼看到顶会信息 -->
[![USENIX Security 2026](https://img.shields.io/badge/USENIX%20Security-2026-blue.svg)](https://www.usenix.org/conference/usenixsecurity26) &nbsp; [Paper & Resources](#-paper--resources) &nbsp;·&nbsp; [Implementation](#ma-acew--eb-ps-benchmark-implementation) &nbsp;·&nbsp; [Benchmarks](#running-benchmarks)

> 🎉 **Accepted to the 35th USENIX Security Symposium (USENIX Security 2026)!**

## ⚠️ Important Notice — Correction in Progress

**January 1, 2027** &nbsp;·&nbsp; A [progress update](#timeline) will be provided by **February 28, 2027**.

Following the publication of our paper, *Differential Trust: Dynamic Multi-Authority Anonymous Credentials with Epoch-Weighted Updates* (USENIX Security 2026), an issue has been brought to our attention concerning the **binding between the long-term and epoch-specific signature components** in the EB-PS construction presented in Section 4.2.

This issue affects the **unforgeability analysis of EB-PS** and has implications for the corresponding **MA-ACEW** construction and its security analysis.

> [!WARNING]
> <a name="usage-advisory"></a>**Usage Advisory.** The current implementation is intended for **research and benchmarking purposes only**. Pending completion and verification of the correction, it should not be relied upon for security-sensitive deployments.

### Proposed Correction

The proposed correction is to use a **common base** $\Gamma = h^\gamma$ for both the long-term and epoch-specific signature components, consistent with the original design intuition described in Section 2.2.

Specifically, the long-term signature component remains unchanged, while the epoch-specific component is computed over the same base $\Gamma$.

$$
s_{\mathsf{lt},i} = \Gamma^{x_i+m_i y_i}
$$

$$
s_{\mathsf{ep},i,j} = \Gamma^{F(\mathsf{ctx},j)\cdot z_{i,j}}
$$

Accordingly, the **aggregate verification equation** would become

$$
e\left(\Gamma',\prod_{i\in I}\left(X_iY_i^{m_i}Z_{i,j}^{F(\mathsf{ctx},j)}\right)\right) = e(s',v),
$$

where $\Gamma'$ and $s'$ denote the randomized base and aggregate signature, respectively, with $\Gamma'\neq 1_{\mathbb{G}_1}$.

This modification retains the separation between long-term credential issuance and independent epoch updates while reducing the number of pairing terms in aggregate verification.

In addition, the signing oracle in the STB-GPS assumption will be revisited to enforce **at most one distinct message per base** $h$ for each issuer, while permitting subsequent epoch updates for the same message.

The above changes constitute our proposed correction and remain subject to **formal security analysis and experimental validation**.

### Scope of the Revision

We plan to publish a **dedicated correction note** documenting the affected sections of the original paper and their corresponding revisions. The revision will cover the following areas.

| Area | Planned revision |
| :--- | :--- |
| **Cryptographic Constructions** | Revisions to the EB-PS construction and the corresponding components of MA-ACEW, including credential issuance, epoch updates, aggregation, randomization, and verification. |
| **Security Definitions and Proofs** | Revisions to the STB-GPS assumption, relevant security definitions, and the corresponding security analysis and proofs of EB-PS and MA-ACEW. |
| **Implementation** | Updates to the affected algorithms in the reference implementation, together with additional correctness and regression tests. |
| **Performance Evaluation** | Re-evaluation of the affected benchmarks and publication of updated experimental results. |

### Timeline

We plan to undertake the detailed revision in **February 2027**. The correction note, updated implementation, and revised experimental results will be made publicly available upon completion and verification.

### Acknowledgments

We sincerely thank the researcher who brought these issues to our attention and proposed the common-base approach and the corresponding refinement of the signing oracle. We greatly appreciate their careful reading of our paper and implementation, as well as their insightful and constructive feedback.

---

## 📄 Paper & Resources

| Resource | Link | Description |
| :--- | :--- | :--- |
| **Full Paper (Local)** | [**Download PDF**](./Full_Paper_Differential%20Trust%20Dynamic%20Multi-Authority%20Anonymous%20Credentials%20with%20Epoch-Weighted%20Updates.pdf) | The full version of the accepted paper, hosted directly in this repository. |
| **Full Paper (arXiv)** | [**arXiv:2609.18811**](https://arxiv.org/abs/2609.18811) | The same full version, hosted on arXiv for public accessibility. |

---

## MA-ACEW & EB-PS Benchmark Implementation

This repository contains Go implementations of two cryptographic schemes:

- **EB-PS** (Epoch-Bound Pointcheval-Sanders Signature)
- **MA-ACEW** (Multi-Authority Anonymous Credentials with Epoch-Based Weights)

The implementation includes benchmarking functions for evaluating the performance of these schemes.

---

### Acknowledgement of External Code

Parts of this implementation reuse and adapt open-source code from **Das et al.** (see [https://github.com/sourav1547/wts](https://github.com/sourav1547/wts)).  
For transparency and proper attribution, we have added comments in each relevant file to indicate the reused portions.

---

### Code Structure

- `maacew/src/`  
  Go implementation of **EB-PS** and **MA-ACEW** schemes.

- `maacew/contracts/`  
  Solidity implementation for smart contract integration.

---

### Dependencies

- [Go](https://golang.org/) **version 1.19.x or higher**  
- Tested on **Ubuntu**

---

### Running Benchmarks

We provide two main benchmark entry points. Other test functions are also available and can be run individually, but the following are the key benchmarks:

#### EB-PS Benchmark

Run the benchmark for EB-PS operations:

```bash
cd maacew/src
go test -v -bench=BenchmarkAllEBPSOperations -run=^#
```

#### MA-ACEW Benchmark

Run the benchmark for MA-ACEW with thresholds:

```bash
cd maacew/src
go test -v -bench=BenchmarkShowAndVerifyWithThresholds -run=^#
```
