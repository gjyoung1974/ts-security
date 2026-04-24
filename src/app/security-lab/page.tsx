import { auth } from "~/server/auth";
import { HydrateClient } from "~/trpc/server";
import { SecurityLab } from "~/app/_components/security-lab";

export default async function SecurityLabPage() {
  const session = await auth();
  return (
    <HydrateClient>
      <SecurityLab session={session} />
    </HydrateClient>
  );
}
