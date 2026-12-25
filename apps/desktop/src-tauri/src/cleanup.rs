use hexawall_cleaner::{Category, Cleaned, Cleaner, Junk};

use crate::error::{AppError, in_background};

fn cleaner() -> Result<Cleaner, AppError> {
    Cleaner::of_user().ok_or_else(|| AppError::new("no_home"))
}

#[tauri::command]
pub async fn find_junk() -> Result<Vec<Junk>, AppError> {
    in_background(|| Ok(cleaner()?.find())).await
}

/// The window names categories only. Which files belong to them is decided here.
#[tauri::command]
pub async fn clean_junk(categories: Vec<Category>) -> Result<Cleaned, AppError> {
    in_background(move || Ok(cleaner()?.clean(&categories))).await
}
