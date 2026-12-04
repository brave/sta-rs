/// Rng impl for the Strobe hash
///
/// FIXME: This should be submitted upstream as a feature-gated
/// extension. Failing that, publish as a separate helper crate
/// to avoid this code duplication.
use core::convert::Infallible;
use rand::rand_core::utils::next_word_via_fill;
use rand::{TryCryptoRng, TryRng};
use strobe_rs::Strobe;

/// StrobeRng implements the Rng trait by using STROBE as an entropy pool
pub struct StrobeRng {
  strobe: Strobe,
}

impl From<Strobe> for StrobeRng {
  fn from(strobe: Strobe) -> Self {
    StrobeRng { strobe }
  }
}

impl TryRng for StrobeRng {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    next_word_via_fill(self)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    next_word_via_fill(self)
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    let dest_len = (dest.len() as u32).to_le_bytes();
    self.strobe.meta_ad(&dest_len, false);
    self.strobe.prf(dest, false);
    Ok(())
  }
}

impl TryCryptoRng for StrobeRng {}
