export function calculateInvoiceTotals(items: Array<{ price: number; qty: number; tax: number }>) {
  let subtotal = 0;
  let totalTax = 0;
  for (const item of items) {
    const lineAmount = item.price * item.qty;
    subtotal += lineAmount;
    totalTax += lineAmount * item.tax;
  }
  const grandTotal = subtotal + totalTax;
  const rounded = Math.round(grandTotal * 100) / 100;
  return { subtotal, totalTax, grandTotal: rounded };
}
