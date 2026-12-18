export function add(a: number, b: number): number {
  return a + b;
}

export function formatGreeting(name: string): string {
  const safeName = name.trim() || "world";
  return `Hello, ${safeName}!`;
}
