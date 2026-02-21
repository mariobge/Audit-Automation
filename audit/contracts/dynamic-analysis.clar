;; DynaGuard - Dynamic Analysis Framework
;; Runtime behavior tracking and anomaly detection for Clarity contracts

(define-constant admin tx-sender)
(define-constant err-unauthorized (err u700))
(define-constant err-not-found (err u701))
(define-constant err-already-exists (err u702))
(define-constant err-no-data (err u703))

;; Anomaly severity levels
(define-constant severity-critical u4)
(define-constant severity-high u3)
(define-constant severity-medium u2)
(define-constant severity-low u1)

;; Runtime execution traces
(define-map execution-traces
    { target-contract: principal, trace-id: uint }
    {
        recorded-at: uint,
        caller: principal,
        total-calls: uint,
        anomalies-detected: uint,
        critical-count: uint,
        high-count: uint,
        medium-count: uint,
        behavior-score: uint,
        is-normal: bool
    }
)

;; Anomaly findings per trace
(define-map anomaly-findings
    { target-contract: principal, trace-id: uint, finding-id: uint }
    {
        anomaly-type: (string-ascii 128),
        severity: uint,
        description: (string-ascii 512),
        remediation: (string-ascii 512),
        exploitability: uint
    }
)

;; Per-contract runtime profile
(define-map runtime-profiles
    { target-contract: principal }
    {
        total-traces: uint,
        last-trace-id: uint,
        first-observed-block: uint,
        last-observed-block: uint,
        cumulative-anomalies: uint
    }
)

(define-data-var trace-counter uint u0)

;; Detection patterns

(define-private (detect-unusual-call-volume
    (calls-in-block uint)
    (expected-max-calls uint)
    (operation-name (string-ascii 128)))

    (if (> calls-in-block expected-max-calls)
        (some {
            anomaly-type: "call-volume-spike",
            severity: severity-high,
            desc: "Function call volume exceeds expected threshold within a single block, indicating potential abuse or DoS probing",
            fix: "Implement per-block call rate limiting using a data-var counter reset per block-height",
            exploit-score: u80
        })
        none
    )
)

(define-private (detect-privilege-escalation
    (caller-is-expected bool)
    (function-is-privileged bool)
    (operation-name (string-ascii 128)))

    (if (and function-is-privileged (not caller-is-expected))
        (some {
            anomaly-type: "privilege-escalation-attempt",
            severity: severity-critical,
            desc: "Privileged function invoked by an unexpected caller at runtime, suggesting an access control bypass attempt",
            fix: "Enforce strict caller whitelisting with asserts! and log all privileged access attempts",
            exploit-score: u95
        })
        none
    )
)

(define-private (detect-abnormal-value-transfer
    (transfer-amount uint)
    (expected-max-amount uint)
    (operation-name (string-ascii 128)))

    (if (> transfer-amount expected-max-amount)
        (some {
            anomaly-type: "abnormal-transfer-amount",
            severity: severity-critical,
            desc: "Transfer amount at runtime exceeds expected maximum, possibly indicating fund draining or parameter manipulation",
            fix: "Add runtime amount ceiling checks with asserts! before every transfer operation",
            exploit-score: u92
        })
        none
    )
)

(define-private (detect-state-drift
    (expected-state-hash (buff 32))
    (actual-state-hash (buff 32))
    (operation-name (string-ascii 128)))

    (if (not (is-eq expected-state-hash actual-state-hash))
        (some {
            anomaly-type: "unexpected-state-drift",
            severity: severity-medium,
            desc: "Contract state deviates from expected snapshot, suggesting unintended side effects or tampered execution path",
            fix: "Add state integrity checks at critical function boundaries and emit events on state transitions",
            exploit-score: u65
        })
        none
    )
)

(define-private (detect-gas-exhaustion-pattern
    (estimated-cost uint)
    (block-limit uint)
    (operation-name (string-ascii 128)))

    (if (>= estimated-cost block-limit)
        (some {
            anomaly-type: "gas-exhaustion-risk",
            severity: severity-medium,
            desc: "Estimated execution cost approaches or exceeds block limit, enabling targeted denial-of-service through costly calls",
            fix: "Refactor expensive operations into batches or off-chain computation with on-chain verification",
            exploit-score: u60
        })
        none
    )
)

;; Main runtime trace entry point
(define-public (record-execution-trace
    (target-contract principal)
    (operation-name (string-ascii 128))
    (calls-in-block uint)
    (expected-max-calls uint)
    (caller-is-expected bool)
    (function-is-privileged bool)
    (transfer-amount uint)
    (expected-max-amount uint)
    (expected-state-hash (buff 32))
    (actual-state-hash (buff 32))
    (estimated-cost uint)
    (block-limit uint))

    (let (
        (trace-id (var-get trace-counter))
        (current-time stacks-block-height)

        (volume-anomaly    (detect-unusual-call-volume calls-in-block expected-max-calls operation-name))
        (privilege-anomaly (detect-privilege-escalation caller-is-expected function-is-privileged operation-name))
        (transfer-anomaly  (detect-abnormal-value-transfer transfer-amount expected-max-amount operation-name))
        (state-anomaly     (detect-state-drift expected-state-hash actual-state-hash operation-name))
        (gas-anomaly       (detect-gas-exhaustion-pattern estimated-cost block-limit operation-name))

        (critical-count (+
            (if (is-some privilege-anomaly) u1 u0)
            (if (is-some transfer-anomaly) u1 u0)))
        (high-count
            (if (is-some volume-anomaly) u1 u0))
        (medium-count (+
            (if (is-some state-anomaly) u1 u0)
            (if (is-some gas-anomaly) u1 u0)))

        (total-anomalies (+ critical-count (+ high-count medium-count)))
        (behavior-score (+
            (* critical-count u30)
            (+ (* high-count u20) (* medium-count u10))))
    )
        (map-set execution-traces
            { target-contract: target-contract, trace-id: trace-id }
            {
                recorded-at: current-time,
                caller: tx-sender,
                total-calls: calls-in-block,
                anomalies-detected: total-anomalies,
                critical-count: critical-count,
                high-count: high-count,
                medium-count: medium-count,
                behavior-score: behavior-score,
                is-normal: (is-eq total-anomalies u0)
            }
        )

        (if (is-some volume-anomaly)
            (record-anomaly target-contract trace-id u1 (unwrap-panic volume-anomaly))
            true)
        (if (is-some privilege-anomaly)
            (record-anomaly target-contract trace-id u2 (unwrap-panic privilege-anomaly))
            true)
        (if (is-some transfer-anomaly)
            (record-anomaly target-contract trace-id u3 (unwrap-panic transfer-anomaly))
            true)
        (if (is-some state-anomaly)
            (record-anomaly target-contract trace-id u4 (unwrap-panic state-anomaly))
            true)
        (if (is-some gas-anomaly)
            (record-anomaly target-contract trace-id u5 (unwrap-panic gas-anomaly))
            true)

        (map-set runtime-profiles
            { target-contract: target-contract }
            (match (map-get? runtime-profiles { target-contract: target-contract })
                existing {
                    total-traces: (+ (get total-traces existing) u1),
                    last-trace-id: trace-id,
                    first-observed-block: (get first-observed-block existing),
                    last-observed-block: current-time,
                    cumulative-anomalies: (+ (get cumulative-anomalies existing) total-anomalies)
                }
                {
                    total-traces: u1,
                    last-trace-id: trace-id,
                    first-observed-block: current-time,
                    last-observed-block: current-time,
                    cumulative-anomalies: total-anomalies
                }
            )
        )

        (var-set trace-counter (+ trace-id u1))
        (ok {
            trace-id: trace-id,
            anomalies-detected: total-anomalies,
            behavior-score: behavior-score,
            is-normal: (is-eq total-anomalies u0)
        })
    )
)

(define-private (record-anomaly
    (target-contract principal)
    (trace-id uint)
    (finding-id uint)
    (anomaly {
        anomaly-type: (string-ascii 128),
        severity: uint,
        desc: (string-ascii 512),
        fix: (string-ascii 512),
        exploit-score: uint
    }))

    (begin
        (map-set anomaly-findings
            { target-contract: target-contract, trace-id: trace-id, finding-id: finding-id }
            {
                anomaly-type: (get anomaly-type anomaly),
                severity: (get severity anomaly),
                description: (get desc anomaly),
                remediation: (get fix anomaly),
                exploitability: (get exploit-score anomaly)
            }
        )
        true
    )
)

;; Read-only queries

(define-read-only (get-trace-results (target-contract principal) (trace-id uint))
    (map-get? execution-traces { target-contract: target-contract, trace-id: trace-id })
)

(define-read-only (get-anomaly-details (target-contract principal) (trace-id uint) (finding-id uint))
    (map-get? anomaly-findings { target-contract: target-contract, trace-id: trace-id, finding-id: finding-id })
)

(define-read-only (get-runtime-profile (target-contract principal))
    (map-get? runtime-profiles { target-contract: target-contract })
)

(define-read-only (is-behavior-normal (target-contract principal) (trace-id uint))
    (match (map-get? execution-traces { target-contract: target-contract, trace-id: trace-id })
        trace (ok (get is-normal trace))
        err-no-data
    )
)

(define-read-only (get-behavior-score (target-contract principal) (trace-id uint))
    (match (map-get? execution-traces { target-contract: target-contract, trace-id: trace-id })
        trace (ok (get behavior-score trace))
        err-no-data
    )
)

(define-read-only (get-total-traces)
    (ok (var-get trace-counter))
)