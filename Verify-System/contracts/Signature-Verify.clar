;; Secure Document Registry & Multi-Party Digital Signature Platform Smart Contract
;; 
;; An enterprise-grade blockchain platform for immutable document registration,
;; cryptographic signature validation, and collaborative approval workflows.
;; Provides tamper-proof document lifecycle management, legally-compliant
;; digital signature verification, and comprehensive audit trails for
;; enterprise, legal, and regulatory compliance use cases.

;; CORE DATA STORAGE STRUCTURES

;; Primary document registry with comprehensive metadata tracking
(define-map document-registry-records
  { document-content-hash: (buff 32) }
  {
    document-owner-principal: principal,
    document-title: (string-utf8 256),
    document-description: (string-utf8 1024),
    registration-timestamp: uint,
    document-lifecycle-status: (string-utf8 20),
    total-approved-signatures: uint
  }
)

;; Cryptographic signature validation and audit records
(define-map digital-signature-audit-trail
  { 
    document-content-hash: (buff 32),
    signature-author-principal: principal
  }
  {
    cryptographic-signature-data: (buff 65),
    signature-creation-timestamp: uint,
    signature-authorization-context: (string-utf8 256),
    signature-validation-status: bool
  }
)

;; Authorized signer public key management registry
(define-map authorized-signer-public-keys
  { signer-principal-address: principal }
  { secp256k1-compressed-public-key: (buff 33) }
)

;; System-wide document registration statistics
(define-data-var platform-total-registered-documents uint u0)

;; ERROR HANDLING AND SYSTEM CONSTANTS

;; Access control and authorization error codes
(define-constant ERR-UNAUTHORIZED-ACCESS (err u401))
(define-constant ERR-DOCUMENT-NOT-FOUND (err u404))
(define-constant ERR-DOCUMENT-ALREADY-EXISTS (err u409))
(define-constant ERR-INVALID-SIGNATURE-FORMAT (err u400))
(define-constant ERR-DUPLICATE-SIGNATURE-ATTEMPT (err u409))
(define-constant ERR-DOCUMENT-ACCESS-DENIED (err u403))
(define-constant ERR-PUBLIC-KEY-NOT-FOUND (err u404))
(define-constant ERR-INVALID-PUBLIC-KEY-FORMAT (err u400))
(define-constant ERR-INVALID-INPUT-PARAMETERS (err u400))

;; Document lifecycle management status indicators
(define-constant document-status-operational u"active")
(define-constant document-status-deactivated u"revoked")

;; Cryptographic validation constants for secp256k1 keys
(define-constant secp256k1-even-prefix 0x02)
(define-constant secp256k1-odd-prefix 0x03)
(define-constant maximum-batch-processing-limit u10)

;; DOCUMENT INFORMATION RETRIEVAL FUNCTIONS

;; Retrieve comprehensive document registration information
(define-read-only (get-document-registration-details (document-content-hash (buff 32)))
  (map-get? document-registry-records { document-content-hash: document-content-hash })
)

;; Verify document existence in platform registry
(define-read-only (check-document-registration-status (document-content-hash (buff 32)))
  (is-some (map-get? document-registry-records { document-content-hash: document-content-hash }))
)

;; Retrieve specific signature audit information
(define-read-only (get-signature-audit-details (document-content-hash (buff 32)) (signature-author-principal principal))
  (map-get? digital-signature-audit-trail { document-content-hash: document-content-hash, signature-author-principal: signature-author-principal })
)

;; Verify if principal has provided authorized signature
(define-read-only (check-principal-signature-status (document-content-hash (buff 32)) (signature-author-principal principal))
  (is-some (map-get? digital-signature-audit-trail { document-content-hash: document-content-hash, signature-author-principal: signature-author-principal }))
)

;; Calculate total validated signatures for specific document
(define-read-only (calculate-document-signature-count (document-content-hash (buff 32)))
  (let ((document-registration-info (get-document-registration-details document-content-hash)))
    (if (is-some document-registration-info)
      (get total-approved-signatures (unwrap-panic document-registration-info))
      u0
    )
  )
)

;; Retrieve authorized public key for signature validation
(define-read-only (get-signer-public-key-information (signer-principal-address principal))
  (map-get? authorized-signer-public-keys { signer-principal-address: signer-principal-address })
)

;; Get platform-wide document registration statistics
(define-read-only (get-platform-document-statistics)
  (var-get platform-total-registered-documents)
)

;; CRYPTOGRAPHIC SIGNATURE VALIDATION FUNCTIONS

;; Perform cryptographic signature authenticity verification
(define-read-only (validate-digital-signature-authenticity 
    (message-content-hash (buff 32))
    (cryptographic-signature-data (buff 65))
    (secp256k1-compressed-public-key (buff 33)))
  (is-eq (secp256k1-recover? message-content-hash cryptographic-signature-data) (ok secp256k1-compressed-public-key))
)

;; Validate secp256k1 compressed public key format compliance
(define-read-only (validate-secp256k1-key-format (secp256k1-compressed-public-key (buff 33)))
  (let (
    (public-key-prefix (unwrap-panic (element-at? secp256k1-compressed-public-key u0)))
  )
    (or 
      (is-eq public-key-prefix secp256k1-even-prefix)
      (is-eq public-key-prefix secp256k1-odd-prefix)
    )
  )
)

;; INPUT VALIDATION AND SANITIZATION UTILITIES

;; Validate string input contains meaningful content
(define-read-only (validate-string-content (input-string-data (string-utf8 1024)))
  (not (is-eq input-string-data u""))
)

;; Validate document description format (optional content allowed)
(define-read-only (validate-document-description-format (document-description (string-utf8 1024)))
  true ;; UTF-8 type constraint ensures format validity
)

;; PUBLIC KEY REGISTRATION AND MANAGEMENT

;; Register cryptographic public key for signature authorization
(define-public (register-signer-public-key (secp256k1-compressed-public-key (buff 33)))
  (begin
    (asserts! (validate-secp256k1-key-format secp256k1-compressed-public-key) ERR-INVALID-PUBLIC-KEY-FORMAT)
    
    (map-set authorized-signer-public-keys
      { signer-principal-address: tx-sender }
      { secp256k1-compressed-public-key: secp256k1-compressed-public-key }
    )
    (ok true)
  )
)

;; DOCUMENT LIFECYCLE MANAGEMENT OPERATIONS

;; Register new document in platform registry with metadata
(define-public (register-new-document-entry 
    (document-content-hash (buff 32))
    (document-title (string-utf8 256))
    (document-description (string-utf8 1024)))
  (let ((current-block-timestamp (unwrap-panic (get-block-info? time (- block-height u1)))))
    (asserts! (validate-string-content document-title) ERR-INVALID-INPUT-PARAMETERS)
    (asserts! (validate-document-description-format document-description) ERR-INVALID-INPUT-PARAMETERS)
    
    (if (check-document-registration-status document-content-hash)
      ERR-DOCUMENT-ALREADY-EXISTS
      (begin
        (map-set document-registry-records
          { document-content-hash: document-content-hash }
          {
            document-owner-principal: tx-sender,
            document-title: document-title,
            document-description: document-description,
            registration-timestamp: current-block-timestamp,
            document-lifecycle-status: document-status-operational,
            total-approved-signatures: u0
          }
        )
        (var-set platform-total-registered-documents (+ (var-get platform-total-registered-documents) u1))
        (ok true)
      )
    )
  )
)

;; Update document metadata information (owner authorization required)
(define-public (update-document-metadata-information
    (document-content-hash (buff 32))
    (updated-document-title (string-utf8 256))
    (updated-document-description (string-utf8 1024)))
  (let ((document-registration-info (get-document-registration-details document-content-hash)))
    (asserts! (is-some document-registration-info) ERR-DOCUMENT-NOT-FOUND)
    (asserts! (validate-string-content updated-document-title) ERR-INVALID-INPUT-PARAMETERS)
    (asserts! (validate-document-description-format updated-document-description) ERR-INVALID-INPUT-PARAMETERS)
    
    (let ((document-registry-data (unwrap-panic document-registration-info)))
      (asserts! (is-eq tx-sender (get document-owner-principal document-registry-data)) ERR-UNAUTHORIZED-ACCESS)
      
      (map-set document-registry-records
        { document-content-hash: document-content-hash }
        (merge document-registry-data { 
          document-title: updated-document-title,
          document-description: updated-document-description
        })
      )
      (ok true)
    )
  )
)

;; Deactivate document access and functionality (owner authorization required)
(define-public (deactivate-document-access (document-content-hash (buff 32)))
  (let ((document-registration-info (get-document-registration-details document-content-hash)))
    (asserts! (is-some document-registration-info) ERR-DOCUMENT-NOT-FOUND)
    
    (let ((document-registry-data (unwrap-panic document-registration-info)))
      (asserts! (is-eq tx-sender (get document-owner-principal document-registry-data)) ERR-UNAUTHORIZED-ACCESS)
      
      (map-set document-registry-records
        { document-content-hash: document-content-hash }
        (merge document-registry-data { document-lifecycle-status: document-status-deactivated })
      )
      (ok true)
    )
  )
)

;; DIGITAL SIGNATURE PROCESSING AND VALIDATION

;; Submit and validate digital signature for document authorization
(define-public (submit-document-digital-signature 
    (document-content-hash (buff 32))
    (cryptographic-signature-data (buff 65))
    (signature-authorization-context (string-utf8 256)))
  (let (
    (document-registration-info (get-document-registration-details document-content-hash))
    (current-block-timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
    (signer-key-registration (get-signer-public-key-information tx-sender))
  )
    (asserts! (is-some document-registration-info) ERR-DOCUMENT-NOT-FOUND)
    (asserts! (is-some signer-key-registration) ERR-PUBLIC-KEY-NOT-FOUND)
    (asserts! (validate-string-content signature-authorization-context) ERR-INVALID-INPUT-PARAMETERS)
    
    (let (
      (document-registry-data (unwrap-panic document-registration-info))
      (signer-public-key (get secp256k1-compressed-public-key (unwrap-panic signer-key-registration)))
      (combined-message-hash (sha256 (concat document-content-hash (sha256 (unwrap! (to-consensus-buff? signature-authorization-context) ERR-INVALID-SIGNATURE-FORMAT)))))
    )
      (asserts! (is-eq (get document-lifecycle-status document-registry-data) document-status-operational) ERR-DOCUMENT-ACCESS-DENIED)
      (asserts! (not (check-principal-signature-status document-content-hash tx-sender)) ERR-DUPLICATE-SIGNATURE-ATTEMPT)
      (asserts! (validate-digital-signature-authenticity combined-message-hash cryptographic-signature-data signer-public-key) ERR-INVALID-SIGNATURE-FORMAT)
      
      (map-set digital-signature-audit-trail
        { document-content-hash: document-content-hash, signature-author-principal: tx-sender }
        { 
          cryptographic-signature-data: cryptographic-signature-data,
          signature-creation-timestamp: current-block-timestamp,
          signature-authorization-context: signature-authorization-context,
          signature-validation-status: true
        }
      )
      
      (map-set document-registry-records
        { document-content-hash: document-content-hash }
        (merge document-registry-data { total-approved-signatures: (+ (get total-approved-signatures document-registry-data) u1) })
      )
      
      (ok true)
    )
  )
)

;; Revoke signature validity (document owner authorization required)
(define-public (revoke-signature-authorization
    (document-content-hash (buff 32))
    (target-signature-author principal))
  (let (
    (document-registration-info (get-document-registration-details document-content-hash))
    (signature-audit-information (get-signature-audit-details document-content-hash target-signature-author))
  )
    (asserts! (is-some document-registration-info) ERR-DOCUMENT-NOT-FOUND)
    (asserts! (is-some signature-audit-information) ERR-INVALID-SIGNATURE-FORMAT)
    
    (let (
      (document-registry-data (unwrap-panic document-registration-info))
      (signature-audit-data (unwrap-panic signature-audit-information))
    )
      (asserts! (is-eq tx-sender (get document-owner-principal document-registry-data)) ERR-UNAUTHORIZED-ACCESS)
      
      (if (get signature-validation-status signature-audit-data)
        (map-set document-registry-records
          { document-content-hash: document-content-hash }
          (merge document-registry-data { total-approved-signatures: (- (get total-approved-signatures document-registry-data) u1) })
        )
        true
      )
      
      (map-set digital-signature-audit-trail
        { document-content-hash: document-content-hash, signature-author-principal: target-signature-author }
        (merge signature-audit-data { signature-validation-status: false })
      )
      (ok true)
    )
  )
)

;; BATCH SIGNATURE VERIFICATION AND PROCESSING

;; Verify multiple signature authorizations for document (batch validation)
(define-public (verify-multiple-signature-authorizations
    (document-content-hash (buff 32))
    (signature-author-principals-list (list 10 principal)))
  (let ((document-registration-info (get-document-registration-details document-content-hash)))
    (asserts! (is-some document-registration-info) ERR-DOCUMENT-NOT-FOUND)
    
    (let ((document-registry-data (unwrap-panic document-registration-info)))
      (asserts! (is-eq (get document-lifecycle-status document-registry-data) document-status-operational) ERR-DOCUMENT-ACCESS-DENIED)
      
      (ok (and
        (or (is-eq (len signature-author-principals-list) u0) 
          (and
            (or (< (len signature-author-principals-list) u1) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u0))))
            (or (< (len signature-author-principals-list) u2) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u1))))
            (or (< (len signature-author-principals-list) u3) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u2))))
            (or (< (len signature-author-principals-list) u4) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u3))))
            (or (< (len signature-author-principals-list) u5) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u4))))
            (or (< (len signature-author-principals-list) u6) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u5))))
            (or (< (len signature-author-principals-list) u7) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u6))))
            (or (< (len signature-author-principals-list) u8) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u7))))
            (or (< (len signature-author-principals-list) u9) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u8))))
            (or (< (len signature-author-principals-list) u10) (check-principal-signature-status document-content-hash (unwrap-panic (element-at signature-author-principals-list u9))))
          )
        )
      ))
    )
  )
)