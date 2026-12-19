// Product name in one place. Visible texts use PRODUCT_NAME (locale strings
// through the {product} placeholder that t() fills); technical names (file
// names, storage keys, links) use PRODUCT_SLUG.
export const PRODUCT_NAME = 'Antipastar'
export const PRODUCT_SLUG = 'antipastar'
export const REPO_URL = `https://github.com/Bumihd/${PRODUCT_SLUG}`
export const AUTHOR_NAME = 'Bumihd'
export const AUTHOR_URL = 'https://github.com/Bumihd'

/** Fills the {product} placeholder of a text with the product name. */
export function withProduct(text: string): string {
  return text.split('{product}').join(PRODUCT_NAME)
}
