import React, { useEffect, useState } from "react";

export function SafeNavbar({ links }: { links: Array<{ id: string; href: string; label: string }> }) {
  const [compact, setCompact] = useState(false);

  useEffect(() => {
    const onResize = () => setCompact(window.innerWidth < 768);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  return (
    <nav data-compact={compact}>
      {links.map((link) => (
        <a key={link.id} href={link.href} target="_blank" rel="noopener noreferrer">
          {link.label}
        </a>
      ))}
    </nav>
  );
}
