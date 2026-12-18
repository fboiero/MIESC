// MIESC Solana fixture (vulnerable): bump seed canonicalization.
// The bump comes from the caller and is fed to create_program_address, so
// several valid PDAs exist for the same seeds and the caller picks one.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod bump_canonicalization {
    use super::*;

    pub fn set_value(ctx: Context<BumpSeed>, key: u64, new_value: u64, bump: u8) -> Result<()> {
        let address = Pubkey::create_program_address(&[key.to_le_bytes().as_ref(), &[bump]], ctx.program_id)
            .map_err(|_| error!(ErrorCode::ConstraintSeeds))?;
        require_keys_eq!(address, ctx.accounts.data.key());
        ctx.accounts.data.value = new_value;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct BumpSeed<'info> {
    #[account(mut)]
    pub data: Account<'info, Data>,
    pub authority: Signer<'info>,
}

#[account]
pub struct Data {
    pub value: u64,
}
