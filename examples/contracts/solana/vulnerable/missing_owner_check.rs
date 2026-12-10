// MIESC Solana fixture (vulnerable): missing owner check.
// `config` is read from raw account data without checking which program owns
// it, so an attacker can pass a look-alike account they created themselves.
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program_pack::Pack;
use anchor_spl::token::spl_token::state::Account as SplTokenAccount;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod missing_owner_check {
    use super::*;

    pub fn log_balance(ctx: Context<LogBalance>) -> Result<()> {
        let token = SplTokenAccount::unpack(&ctx.accounts.token.data.borrow())?;
        require_keys_eq!(ctx.accounts.authority.key(), token.owner);
        msg!("Your balance is: {}", token.amount);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct LogBalance<'info> {
    /// CHECK: owner is never verified
    pub token: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
