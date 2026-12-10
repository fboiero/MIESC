// MIESC Solana fixture (vulnerable): type cosplay.
// Raw bytes are deserialized as `User` with no discriminator, so any account
// with the same layout (for example a Metadata account) passes as a User.
use anchor_lang::prelude::*;
use borsh::{BorshDeserialize, BorshSerialize};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod type_cosplay {
    use super::*;

    pub fn update_user(ctx: Context<UpdateUser>) -> Result<()> {
        let user = User::try_from_slice(&ctx.accounts.user.data.borrow()).unwrap();
        require_keys_eq!(ctx.accounts.user.owner, ctx.program_id);
        require_keys_eq!(user.authority, ctx.accounts.authority.key());
        msg!("GM {}", user.authority);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdateUser<'info> {
    /// CHECK: deserialized by hand, no discriminator
    pub user: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct User {
    pub authority: Pubkey,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Metadata {
    pub account: Pubkey,
}
