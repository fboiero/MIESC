# Solana / Anchor fixtures

Seven small Anchor programs, each seeded with **one** vulnerability class from
[sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks), and their fixed
counterparts. Ground truth is in `labels.json`.

| File | Seeded class | Fix in `clean/` |
|------|--------------|-----------------|
| `missing_signer.rs` | Authority is an `AccountInfo`; its signature is never checked | `Signer<'info>` + `has_one` |
| `missing_owner_check.rs` | Token data unpacked from an `UncheckedAccount` with no owner check | Typed `Account<'info, TokenAccount>` |
| `arbitrary_cpi.rs` | `invoke` on a caller-supplied token program | `Program<'info, Token>` + `token::transfer` |
| `bump_canonicalization.rs` | `create_program_address` with a caller-supplied bump | `seeds` + stored canonical `bump` |
| `unchecked_arithmetic.rs` | `balance += amount` on a `u64` | `checked_add` |
| `type_cosplay.rs` | `User::try_from_slice` on raw bytes, no discriminator | `Account<'info, User>` |
| `closing_accounts.rs` | Lamports zeroed by hand, data left in place | `#[account(close = destination)]` |

They are not compiled in CI; they only need to be valid enough for the static
analyzers. Scan them with:

```bash
miesc scan examples/contracts/solana/vulnerable
miesc scan examples/contracts/solana/clean
```
