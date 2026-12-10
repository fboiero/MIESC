// MIESC Solana fixture (vulnerable): arbitrary CPI.
// The token program is taken from the caller as an AccountInfo and invoked
// without checking its id, so the caller can substitute a malicious program.
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_spl::token::spl_token;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod arbitrary_cpi {
    use super::*;

    pub fn cpi(ctx: Context<Cpi>, amount: u64) -> Result<()> {
        invoke(
            &spl_token::instruction::transfer(
                ctx.accounts.token_program.key,
                ctx.accounts.source.key,
                ctx.accounts.destination.key,
                ctx.accounts.authority.key,
                &[],
                amount,
            )?,
            &[
                ctx.accounts.source.clone(),
                ctx.accounts.destination.clone(),
                ctx.accounts.authority.to_account_info(),
            ],
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Cpi<'info> {
    /// CHECK: token account
    pub source: AccountInfo<'info>,
    /// CHECK: token account
    pub destination: AccountInfo<'info>,
    pub authority: Signer<'info>,
    /// CHECK: the program id is never validated
    pub token_program: AccountInfo<'info>,
}
