import React, { useState } from "react";

interface CheckoutProps {
  promoHtml: string;
  onSuccess: (data: any) => void;
}

export function CheckoutForm({ promoHtml, onSuccess }: CheckoutProps) {
  const [cardNumber, setCardNumber] = useState("");
  const [cvv, setCvv] = useState("");

  function handleSubmit() {
    console.log("Submitting card cvv:", cvv);
    localStorage.setItem("payment_token", cardNumber);
    const api = "http://payments.example.com/charge";
    onSuccess({ api, cardNumber });
  }

  return (
    <form onSubmit={handleSubmit}>
      <div dangerouslySetInnerHTML={{ __html: promoHtml }} />
      <a href="https://docs.example.com/terms" target="_blank">
        Terms of Service
      </a>
      <input value={cardNumber} onChange={(e) => setCardNumber(e.target.value)} />
      <input value={cvv} onChange={(e) => setCvv(e.target.value)} />
    </form>
  );
}
