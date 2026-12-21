import { Button } from "../../components/ui/button";
import { EnableTOTP } from "../auth/AccountPage";
import { useInstance } from "../fleet/instance";
import { StepCard } from "./StepCard";

/**
 * Step 1b: turn on TOTP (reuses the Account page form) or skip it for this visit. Another instance (through the
 * controller): pairing the authenticator app shows the secret key, so it happens in that instance's own UI.
 */
export function StepTwoFactor({ onSkip }: { onSkip: () => void }) {
  const remote = useInstance() !== null;
  return (
    <StepCard
      title="Two-factor login"
      why="npme controls every site behind it. With two-factor login a stolen password is not enough: the login also asks for a code from your phone."
    >
      {remote ? (
        <p className="text-sm text-muted">
          Two-factor login of this instance is turned on in its own UI (Account page): the authenticator app is paired there. Skip this step here.
        </p>
      ) : (
        <EnableTOTP />
      )}
      <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
        <Button variant="ghost" onClick={onSkip}>
          Skip (not recommended)
        </Button>
        <p className="text-[13px] text-muted">You can turn it on later on the Account page.</p>
      </div>
    </StepCard>
  );
}
