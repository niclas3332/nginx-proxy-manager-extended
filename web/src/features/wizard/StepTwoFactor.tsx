import { Button } from "../../components/ui/button";
import { EnableTOTP } from "../auth/AccountPage";
import { StepCard } from "./StepCard";

/** Step 1b: turn on TOTP (reuses the Account page form) or skip it for this visit. */
export function StepTwoFactor({ onSkip }: { onSkip: () => void }) {
  return (
    <StepCard
      title="Two-factor login"
      why="npme controls every site behind it. With two-factor login a stolen password is not enough: the login also asks for a code from your phone."
    >
      <EnableTOTP />
      <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
        <Button variant="ghost" onClick={onSkip}>
          Skip (not recommended)
        </Button>
        <p className="text-[13px] text-muted">You can turn it on later on the Account page.</p>
      </div>
    </StepCard>
  );
}
