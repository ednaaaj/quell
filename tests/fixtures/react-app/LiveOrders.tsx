import React, { useEffect, useState } from "react";

export function LiveOrders({ orders }: { orders: Array<{ id: string; total: number }> }) {
  const [tick, setTick] = useState(0);

  useEffect(() => {
    setInterval(() => {
      setTick((t) => t + 1);
    }, 3000);
  }, []);

  return (
    <ul>
      {orders.map((order, index) => (
        <li key={index}>
          #{order.id} — ${order.total} (sync {tick})
        </li>
      ))}
    </ul>
  );
}
