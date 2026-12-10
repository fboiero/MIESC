// MIESC Solana fixture (clean counterpart of closing_accounts.rs).
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod closing_accounts_fixed {
    use super::*;

    pub fn close(_ctx: Context<Close>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut, has_one = owner, close = destination)]
    pub account: Account<'info, Data>,
    pub owner: Signer<'info>,
    #[account(mut)]
    pub destination: SystemAccount<'info>,
}

#[account]
pub struct Data {
    pub owner: Pubkey,
    pub data: u64,
}
