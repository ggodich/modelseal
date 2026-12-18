## **Code review: Full model integrity verification**

The module follows a sensible verification order: validate the manifest signature, check the file size, and compare the SHA-256 hash of every chunk.

However, there are several correctness and security issues. **The most serious is that the function can return&#x20;**`STATUS_OK`**&#x20;without verifying the entire model file.**

Line references below count the opening module docstring as line 1. Since the implementations of `Manifest`, `require_valid_signature()` and `iter_chunks()` were not provided, issues that depend on their behaviour are identified separately.

## **1. Concrete bugs and security issues**

| ID | Lines | Severity | Problem                                                      |
| -- | ----- | -------- | ------------------------------------------------------------ |
| 1  | 53–60 | High     | TOCTOU race condition                                        |
| 2  | 60–66 | High     | Incomplete verification can return `OK`                      |
| 3  | 63    | Medium   | Possible `IndexError`                                        |
| 4  | 48–60 | Medium   | Unhandled filesystem exceptions                              |
| 5  | 48–63 | High\*   | Missing manifest structure validation                        |
| 6  | 60    | High\*   | Invalid chunk size handling                                  |
| 7  | 48–63 | Medium\* | Mutable manifest after signature verification                |
| 8  | 53–60 | Medium\* | Symbolic links and special files                             |
| 9  | 64    | Low      | Unbounded mismatch list                                      |
| 10 | 36–69 | High\*   | Verified file may differ from the subsequently deployed file |

\* Severity depends on the surrounding implementation and threat model.

### **1. TOCTOU race condition**

**Lines 53 and 63:**

```
actual_size = os.path.getsize(path)
```

```
for index, block in enumerate(iter_chunks(path, manifest.chunk_size)):
```

**Problem:** The file size is checked separately from the file-reading operation. Between these operations, another process could replace, truncate or modify the file.

This is a Time-of-Check to Time-of-Use (TOCTOU) vulnerability.

**Suggested fix:** Open the file once, obtain its size using `os.fstat()` and read every chunk through the same file descriptor.

```
with open(path, "rb") as file:    actual_size = os.fstat(file.fileno()).st_size
```

Refactor `iter_chunks()` to accept an open file object. For protection against concurrent in-place modifications, use a trusted immutable snapshot or enforce appropriate write restrictions.

### **2. Incomplete verification can return&#x20;**`STATUS_OK`

**Lines 63–69:**

```
for index, block in enumerate(iter_chunks(path, manifest.chunk_size)):    bytes_read += len(block)    checked += 1    if sha256_hex(block) != manifest.chunk_hashes[index]:        mismatched.append(index)status = STATUS_TAMPERED if mismatched else STATUS_OK
```

**Problem:** The function never verifies that all expected chunks were actually read.

If the file is truncated after the size check, the iterator could terminate early. If the remaining chunks are correct, the function incorrectly reports `STATUS_OK`.

Example:

Manifest: 5 expected chunks

Chunk 0

Chunk 1

Chunk 2

Chunk 3

Chunk 4

Actual read after concurrent truncation

Verified

Verified

Missing

Missing

Missing

Current result

OK — false negative

Expected result

TAMPERED

**Suggested fix:** Validate both the number of chunks and the total number of bytes read before returning `STATUS_OK`.

```
if checked != len(manifest.chunk_hashes):    return done(VerificationReport(        status=STATUS_TAMPERED,        chunks_checked=checked,        mismatched_chunks=mismatched,        bytes_read=bytes_read,        reason="Unexpected number of chunks",    ))if bytes_read != manifest.file_size:    return done(VerificationReport(        status=STATUS_TAMPERED,        chunks_checked=checked,        mismatched_chunks=mismatched,        bytes_read=bytes_read,        reason="Unexpected number of bytes read",    ))
```

### **3. Unhandled&#x20;**`IndexError`

**Line 66:**

```
if sha256_hex(block) != manifest.chunk_hashes[index]:
```

**Problem:** If the file contains more chunks than the manifest, accessing `manifest.chunk_hashes[index]` raises an `IndexError`.

This could occur when:

- The file grows after the initial size check.
- The manifest contains too few hashes.
- The chunk iterator produces unexpected extra chunks.

**Suggested fix:** Check the index before accessing the list.

```
if index >= len(manifest.chunk_hashes):    return done(VerificationReport(        status=STATUS_TAMPERED,        chunks_checked=checked,        bytes_read=bytes_read,        reason="Unexpected extra chunk",    ))
```

### **4. Unhandled filesystem exceptions**

**Lines 53 and 63:**

```
actual_size = os.path.getsize(path)
```

```
for index, block in enumerate(iter_chunks(path, manifest.chunk_size)):
```

**Problem:** Filesystem operations can raise exceptions that are not handled by the verification function.

Examples:

- `FileNotFoundError`
- `PermissionError`
- `IsADirectoryError`
- Other `OSError` exceptions

Instead of returning a `VerificationReport`, the function terminates with an exception.

**Suggested fix:** Introduce a separate status for verification failures caused by I/O problems.

```
STATUS_IO_ERROR = "IO_ERROR"
```

Wrap filesystem operations in an appropriate exception handler:

```
except OSError as exc:    return done(VerificationReport(        status=STATUS_IO_ERROR,        reason=str(exc),    ))
```

An I/O failure does not necessarily establish that the model was tampered with. However, the caller must reject any result other than `STATUS_OK`.

### **5. Missing manifest structure validation**

**Lines 48–51, 54 and 66.**

**Problem:** A valid signature establishes authenticity and integrity of the signed data, but does not necessarily establish that the data is structurally or semantically valid.

The function does not explicitly validate:

- Whether `file_size` is a non-negative integer.
- Whether `chunk_size` is a positive integer.
- Whether the expected chunk count matches the number of hashes.
- Whether each hash is a valid SHA-256 hexadecimal digest.

A malformed but correctly signed manifest could produce incorrect results or exceptions.

**Suggested fix:** Validate the manifest schema and invariants before processing the model.

```
expected_chunks = (    manifest.file_size + manifest.chunk_size - 1) // manifest.chunk_sizeif len(manifest.chunk_hashes) != expected_chunks:    return done(VerificationReport(        status=STATUS_MANIFEST_INVALID,        reason="Invalid manifest chunk count",    ))
```

Each SHA-256 hexadecimal digest should contain exactly 64 hexadecimal characters.

This issue is already mitigated if the `Manifest` class or `require_valid_signature()` reliably enforces these constraints.

### **6. Invalid chunk size**

**Line 63:**

```
iter_chunks(path, manifest.chunk_size)
```

**Problem:** There is no explicit validation of `manifest.chunk_size`.

Possible consequences, depending on `iter_chunks()`:

| Chunk size      | Potential behaviour                            |
| --------------- | ---------------------------------------------- |
| `0`             | No chunks are read; false `OK` result          |
| Negative        | Entire file loaded into memory or an exception |
| Extremely large | Excessive memory allocation                    |
| Non-integer     | `TypeError`                                    |

**Suggested fix:** Validate the chunk size before using it.

```
if type(manifest.chunk_size) is not int or manifest.chunk_size <= 0:    return done(VerificationReport(        status=STATUS_MANIFEST_INVALID,        reason="Invalid chunk size",    ))
```

Consider enforcing a configurable maximum chunk size to prevent excessive memory consumption.

### **7. Mutable manifest after signature verification**

**Lines 49–66:**

```
require_valid_signature(manifest, key)
```

**Problem:** The manifest is authenticated once, but its attributes are accessed repeatedly afterward.

If the manifest is mutable and shared with another thread or component, its chunk hashes or other fields could change after signature validation.

The verifier would then use data different from the data that was authenticated.

**Suggested fix:** Create an immutable snapshot of the manifest and verify and use that same snapshot throughout the operation.

Possible measures:

- Use a frozen dataclass.
- Store `chunk_hashes` as a tuple instead of a list.
- Ensure nested manifest data is also immutable.

A frozen dataclass alone is insufficient if it contains mutable lists.

### **8. Symbolic links and special files**

**Lines 53 and 63.**

**Problem:** The function does not explicitly restrict verification to regular files.

An untrusted path could refer to:

- A symbolic link.
- A device file.
- A named pipe.
- A directory.

Depending on the platform and iterator implementation, this could cause unexpected behaviour, blocking, unauthorized file access or additional race conditions.

**Suggested fix:** Validate the opened file type using `os.fstat()` and `stat.S_ISREG()`.

```
import statfile_stat = os.fstat(file.fileno())if not stat.S_ISREG(file_stat.st_mode):    # Return an appropriate failure report.
```

If symbolic links are prohibited by the security policy, enforce that when opening the file, using platform-supported mechanisms such as `os.O_NOFOLLOW` where available.

### **9. Unbounded memory usage for mismatch reporting**

**Lines 60 and 67:**

```
mismatched: list[int] = []
```

```
mismatched.append(index)
```

**Problem:** Every mismatched chunk index is stored in memory.

For very large model files containing many corrupted chunks, the mismatch list could consume significant memory.

Time complexity is linear in the number of chunks, while additional mismatch-reporting memory is linear in the number of mismatches.

**Suggested fix:** If exhaustive mismatch reporting is not required, maintain a total mismatch counter and store only a configurable number of mismatched indices.

```
mismatch_count += 1if len(mismatched) < MAX_REPORTED_MISMATCHES:    mismatched.append(index)
```

The report should indicate whether the mismatch list was truncated.

If exhaustive reporting is an explicit requirement, retain the existing behaviour and document its memory cost.

### **10. Verification does not guarantee integrity at deployment time**

**Lines 37–72.**

**Problem:** Even if the verification succeeds, the file could be modified or replaced afterward, before the ML framework loads it.

Consequently, the application could deploy a model different from the one that was verified.

**Suggested fix:** Bind verification to the subsequent model-loading operation.

Depending on the application architecture:

- Load the model from the same verified immutable snapshot.
- Use protected, read-only model storage.
- Restrict write permissions on verified model artifacts.

This is an architectural security issue that cannot be completely resolved inside `verify_full()` alone.

## **2. Recommended test cases**

| Test case                                    | Expected result                                              |
| -------------------------------------------- | ------------------------------------------------------------ |
| Valid file and signed manifest               | `OK`                                                         |
| One modified chunk                           | `TAMPERED`                                                   |
| All chunks modified                          | `TAMPERED`                                                   |
| Incorrect manifest signature                 | `MANIFEST_INVALID`                                           |
| Incorrect verification key                   | `MANIFEST_INVALID`                                           |
| File smaller than manifest                   | `TAMPERED`                                                   |
| File larger than manifest                    | `TAMPERED`                                                   |
| File truncated during verification           | `TAMPERED` or verification failure                           |
| Extra chunk during verification              | `TAMPERED`, no exception                                     |
| Valid empty file with zero hashes            | `OK`                                                         |
| Empty file with non-empty hash list          | `MANIFEST_INVALID`                                           |
| Zero or negative chunk size                  | `MANIFEST_INVALID`                                           |
| Malformed SHA-256 digest                     | `MANIFEST_INVALID`                                           |
| Incorrect manifest hash count                | `MANIFEST_INVALID`                                           |
| Nonexistent file                             | `IO_ERROR`                                                   |
| Insufficient file permissions                | `IO_ERROR`                                                   |
| Valid partial final chunk                    | `OK`                                                         |
| File replaced between size check and reading | Verification failure or verification of a protected snapshot |

## **3. What the module does correctly**

- Validates the manifest signature before reading model contents.
- Uses SHA-256, an appropriate cryptographic hash for integrity verification.
- Checks the model file size.
- Records mismatched chunk indices.
- Uses `time.perf_counter()` for elapsed-time measurements.
- Uses `field(default_factory=list)` to avoid shared mutable dataclass defaults.
- Separates manifest-signature failures from detected model tampering.

## **4. Overall assessment**

## **Security readiness**

Requires fixes before production use

High severity, including conditional findings\
**5**

Medium severity\
**4**

Low severity\
**1**

**Highest-priority fixes:**

1. Verify the final chunk count and total bytes read.
2. Eliminate the separate file-size and file-opening race condition.
3. Validate manifest structure and chunk size.
4. Handle filesystem errors and unexpected extra chunks.
5. Ensure the deployed model is the same model that was verified.

**Conclusion:** The module is a reasonable starting point, but it does not currently guarantee complete file integrity verification under all edge cases or concurrent modifications. In particular, its ability to return `STATUS_OK` after an incomplete read undermines its intended role as the ground-truth verifier for the ModelSeal spot-check experiment.

**Review limitations:** This is a static code review; the module was not executed, and its dependencies were not inspected. Conditional findings may already be mitigated elsewhere in the project. The detailed line references supersede the approximate ranges in the opening summary table.