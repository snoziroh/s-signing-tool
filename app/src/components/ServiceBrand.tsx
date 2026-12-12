import esignerLogo from "../assets/services/esigner.png";
import digicoreWebLogo from "../assets/services/digicore-web.png";

export const serviceBrands = {
  esign: { name: "eSigner", version: "1.1.0", logo: esignerLogo },
  ctsign: { name: "Digicore Web", version: "1.0.0", logo: digicoreWebLogo },
} as const;

export function ServiceLogo({ service, className }: { service: keyof typeof serviceBrands; className?: string }) {
  const brand = serviceBrands[service];
  return <img src={brand.logo} alt={`Logo ${brand.name}`} className={className} draggable={false} />;
}
