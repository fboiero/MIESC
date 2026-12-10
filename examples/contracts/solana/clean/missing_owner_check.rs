// MIESC Solana fixture (clean counterpart of missing_owner_check.rs).
use anchor_lang::prelude::*;
use anchor_spl::token::TokenAccount;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod missing_owner_check_fixed {
    use super::*;

    pub fn log_balance(ctx: Context<LogBalance>) -> Result<()> {
        msg!("Your balance is: {}", ctx.accounts.token.amount);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct LogBalance<'info> {
    #[account(constraint = authority.key() == token.owner)]
    pub token: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
}
