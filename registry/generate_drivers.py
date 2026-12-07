#!/usr/bin/env python3
"""
Generates the curated 200-driver community TOML registry in registry/drivers/*.toml
and updates registry/manifest.json with exact SHA-256 digests.
Every driver declares real CLI or REST/GraphQL actions with strict read/mutate/destructive safety tiers.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DRV_DIR = ROOT / "drivers"
DRV_DIR.mkdir(parents=True, exist_ok=True)

# Format:
# (id, scheme, category, summary, requires, introspect, [(act_name, tier, desc, cmd), ...])
DRIVERS_SPEC = [
    # ── 1. Cloud & Hosting (22) ──────────────────────────────────────────────
    ("cloudflare", "cf://", "cloud", "Cloudflare Wrangler driver for Workers, KV, D1 & deploys", ["wrangler"],
     "wrangler whoami", [
         ("deployments", "read", "List recent Worker deployments", "wrangler deployments list"),
         ("kv_list", "read", "List KV namespaces", "wrangler kv namespace list"),
         ("d1_query", "read", "Run a D1 SQL query on DB in target", 'wrangler d1 execute "$TAPY_TARGET" --command "$TAPY_PAYLOAD"'),
         ("deploy", "mutate", "Deploy current Cloudflare Worker", "wrangler deploy"),
         ("delete_worker", "destructive", "Delete deployed Worker in target", 'wrangler delete --name "$TAPY_TARGET" --force'),
     ]),
    ("gcp", "gcp://", "cloud", "Google Cloud (gcloud) driver for projects, VMs, Cloud Run & logs", ["gcloud"],
     "gcloud config list --format='table(core.account,core.project,compute.region)'", [
         ("projects", "read", "List accessible GCP projects", "gcloud projects list --limit=20"),
         ("instances", "read", "List Compute Engine VM instances", "gcloud compute instances list"),
         ("services", "read", "List Cloud Run services", "gcloud run services list"),
         ("logs", "read", "Read Cloud Logging entries", 'gcloud logging read "${TAPY_PAYLOAD:-severity>=ERROR}" --limit=15'),
         ("delete_service", "destructive", "Delete Cloud Run service in target", 'gcloud run services delete "$TAPY_TARGET" --quiet'),
     ]),
    ("azure", "az://", "cloud", "Microsoft Azure CLI driver for subscriptions, resource groups & VMs", ["az"],
     "az account show -o table", [
         ("groups", "read", "List Azure resource groups", "az group list -o table"),
         ("vms", "read", "List Azure virtual machines", "az vm list -o table"),
         ("webapps", "read", "List Azure App Service web apps", "az webapp list -o table"),
         ("restart_vm", "mutate", "Restart VM in target (format: group/vm)", 'az vm restart --ids "$TAPY_TARGET"'),
         ("delete_group", "destructive", "Delete Azure resource group in target", 'az group delete --name "$TAPY_TARGET" --yes --no-wait'),
     ]),
    ("digitalocean", "do://", "cloud", "DigitalOcean doctl driver for droplets, apps, Kubernetes & volumes", ["doctl"],
     "doctl account get", [
         ("droplets", "read", "List DigitalOcean droplets", "doctl compute droplet list"),
         ("apps", "read", "List App Platform apps", "doctl apps list"),
         ("k8s", "read", "List DOKS Kubernetes clusters", "doctl kubernetes cluster list"),
         ("reboot", "mutate", "Reboot droplet ID in target", 'doctl compute droplet-action reboot "$TAPY_TARGET"'),
         ("delete_droplet", "destructive", "Destroy droplet ID in target", 'doctl compute droplet delete "$TAPY_TARGET" --force'),
     ]),
    ("hetzner", "hcloud://", "cloud", "Hetzner Cloud (hcloud) driver for servers, networks & volumes", ["hcloud"],
     "hcloud context active && hcloud server list", [
         ("servers", "read", "List Hetzner Cloud servers", "hcloud server list"),
         ("volumes", "read", "List attached storage volumes", "hcloud volume list"),
         ("firewalls", "read", "List Hetzner firewalls", "hcloud firewall list"),
         ("reboot", "mutate", "Reboot server in target", 'hcloud server reboot "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete server in target", 'hcloud server delete "$TAPY_TARGET"'),
     ]),
    ("linode", "linode://", "cloud", "Akamai Linode CLI driver for instances, domains & nodebalancers", ["linode-cli"],
     "linode-cli account view", [
         ("instances", "read", "List Linode instances", "linode-cli linodes list"),
         ("domains", "read", "List DNS domains", "linode-cli domains list"),
         ("reboot", "mutate", "Reboot Linode ID in target", 'linode-cli linodes reboot "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Linode ID in target", 'linode-cli linodes delete "$TAPY_TARGET"'),
     ]),
    ("vultr", "vultr://", "cloud", "Vultr CLI driver for cloud compute instances, regions & DNS", ["vultr-cli"],
     "vultr-cli account", [
         ("instances", "read", "List Vultr instances", "vultr-cli instance list"),
         ("domains", "read", "List Vultr DNS domains", "vultr-cli dns domain list"),
         ("reboot", "mutate", "Reboot instance ID in target", 'vultr-cli instance reboot "$TAPY_TARGET"'),
         ("delete", "destructive", "Destroy instance ID in target", 'vultr-cli instance delete "$TAPY_TARGET"'),
     ]),
    ("oracle-cloud", "oci://", "cloud", "Oracle Cloud Infrastructure (oci) CLI driver for compute & buckets", ["oci"],
     "oci --version && oci iam region-subscription list --output table", [
         ("instances", "read", "List compute instances in compartment target", 'oci compute instance list --compartment-id "$TAPY_TARGET" --output table'),
         ("buckets", "read", "List Object Storage buckets in compartment target", 'oci os bucket list --compartment-id "$TAPY_TARGET" --output table'),
         ("stop_instance", "mutate", "Soft-stop compute instance OCID in target", 'oci compute instance action --instance-id "$TAPY_TARGET" --action SOFTSTOP'),
         ("terminate", "destructive", "Terminate compute instance OCID in target", 'oci compute instance terminate --instance-id "$TAPY_TARGET" --force'),
     ]),
    ("heroku", "heroku://", "cloud", "Heroku CLI driver for apps, dynos, releases & live logs", ["heroku"],
     "heroku auth:whoami && heroku apps", [
         ("apps", "read", "List Heroku apps", "heroku apps"),
         ("ps", "read", "Show running dynos for app in target", 'heroku ps -a "$TAPY_TARGET"'),
         ("logs", "read", "Tail recent logs for app in target", 'heroku logs -n "${TAPY_PAYLOAD:-80}" -a "$TAPY_TARGET"'),
         ("restart", "mutate", "Restart dynos for app in target", 'heroku ps:restart -a "$TAPY_TARGET"'),
         ("rollback", "mutate", "Roll back app in target to previous release", 'heroku rollback -a "$TAPY_TARGET"'),
         ("destroy", "destructive", "Destroy Heroku app in target", 'heroku apps:destroy -a "$TAPY_TARGET" --confirm "$TAPY_TARGET"'),
     ]),
    ("railway", "railway://", "cloud", "Railway CLI driver for projects, status, logs & deploys", ["railway"],
     "railway whoami && railway status", [
         ("status", "read", "Show linked Railway project status", "railway status"),
         ("logs", "read", "Fetch recent Railway deployment logs", "railway logs --lines 60"),
         ("variables", "read", "List variable keys for current service", "railway variables --kv | cut -d= -f1"),
         ("up", "mutate", "Deploy current directory to Railway", "railway up --detach"),
         ("down", "destructive", "Remove most recent Railway deployment", "railway down -y"),
     ]),
    ("render", "render://", "cloud", "Render REST API driver for services, deploys & restarts", ["curl", "$RENDER_API_KEY"],
     'test -n "$RENDER_API_KEY" && curl -fsSL -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services?limit=10" || echo "Set RENDER_API_KEY"', [
         ("services", "read", "List Render services", 'curl -fsSL -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services?limit=20"'),
         ("deploys", "read", "List deploys for service ID in target", 'curl -fsSL -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services/$TAPY_TARGET/deploys?limit=10"'),
         ("deploy", "mutate", "Trigger a new deploy for service ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services/$TAPY_TARGET/deploys"'),
         ("suspend", "destructive", "Suspend service ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $RENDER_API_KEY" "https://api.render.com/v1/services/$TAPY_TARGET/suspend"'),
     ]),
    ("netlify", "netlify://", "cloud", "Netlify CLI driver for sites, status, env keys & deploys", ["netlify"],
     "netlify status", [
         ("sites", "read", "List Netlify sites", "netlify sites:list"),
         ("status", "read", "Show current linked Netlify site status", "netlify status"),
         ("deploy", "mutate", "Deploy draft preview to Netlify", "netlify deploy"),
         ("deploy_prod", "mutate", "Deploy to production on Netlify", "netlify deploy --prod"),
         ("delete_site", "destructive", "Delete Netlify site ID in target", 'netlify sites:delete "$TAPY_TARGET" --force'),
     ]),
    ("scaleway", "scw://", "cloud", "Scaleway CLI (scw) driver for instances, Kubernetes & buckets", ["scw"],
     "scw info", [
         ("servers", "read", "List Scaleway compute instances", "scw instance server list"),
         ("k8s", "read", "List Scaleway Kapsule clusters", "scw k8s cluster list"),
         ("reboot", "mutate", "Reboot instance ID in target", 'scw instance server reboot "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete instance ID in target", 'scw instance server delete "$TAPY_TARGET"'),
     ]),
    ("civo", "civo://", "cloud", "Civo CLI driver for fast K3s Kubernetes clusters & instances", ["civo"],
     "civo region ls && civo kubernetes ls", [
         ("clusters", "read", "List Civo Kubernetes clusters", "civo kubernetes ls"),
         ("instances", "read", "List Civo compute instances", "civo instance ls"),
         ("scale", "mutate", "Scale cluster in target to node count in payload", 'civo kubernetes scale "$TAPY_TARGET" --nodes "$TAPY_PAYLOAD"'),
         ("delete_cluster", "destructive", "Delete cluster in target", 'civo kubernetes rm "$TAPY_TARGET" --yes'),
     ]),
    ("fastly", "fastly://", "cloud", "Fastly CLI driver for CDN services, Compute@Edge & cache purges", ["fastly"],
     "fastly whoami && fastly service list", [
         ("services", "read", "List Fastly CDN/Compute services", "fastly service list"),
         ("stats", "read", "Show realtime stats for service ID in target", 'fastly stats realtime --service-id "$TAPY_TARGET"'),
         ("purge", "mutate", "Purge URL in payload for service ID in target", 'fastly purge --service-id "$TAPY_TARGET" --url "$TAPY_PAYLOAD"'),
         ("purge_all", "destructive", "Purge entire CDN cache for service ID in target", 'fastly purge --service-id "$TAPY_TARGET" --all'),
     ]),
    ("bunny", "bunny://", "cloud", "Bunny.net REST API driver for Pull Zones, Storage & cache purges", ["curl", "$BUNNY_API_KEY"],
     'test -n "$BUNNY_API_KEY" && curl -fsSL -H "AccessKey: $BUNNY_API_KEY" "https://api.bunny.net/pullzone" | head -c 500 || echo "Set BUNNY_API_KEY"', [
         ("zones", "read", "List Bunny Pull Zones", 'curl -fsSL -H "AccessKey: $BUNNY_API_KEY" "https://api.bunny.net/pullzone"'),
         ("purge", "mutate", "Purge Pull Zone ID in target", 'curl -fsSL -X POST -H "AccessKey: $BUNNY_API_KEY" "https://api.bunny.net/pullzone/$TAPY_TARGET/purgeCache"'),
         ("delete_zone", "destructive", "Delete Pull Zone ID in target", 'curl -fsSL -X DELETE -H "AccessKey: $BUNNY_API_KEY" "https://api.bunny.net/pullzone/$TAPY_TARGET"'),
     ]),
    ("deno-deploy", "denodeploy://", "cloud", "Deno Deploy (deployctl) driver for edge projects & logs", ["deployctl"],
     "deployctl --version && deployctl projects list", [
         ("projects", "read", "List Deno Deploy projects", "deployctl projects list"),
         ("logs", "read", "Stream recent logs for project in target", 'deployctl logs --project="$TAPY_TARGET" --limit=50'),
         ("deploy", "mutate", "Deploy entrypoint in payload to project in target", 'deployctl deploy --project="$TAPY_TARGET" "${TAPY_PAYLOAD:-main.ts}"'),
     ]),
    ("coolify", "coolify://", "cloud", "Coolify REST API driver for self-hosted apps, servers & deploys", ["curl", "$COOLIFY_URL", "$COOLIFY_TOKEN"],
     'test -n "$COOLIFY_URL" && curl -fsSL -H "Authorization: Bearer $COOLIFY_TOKEN" "$COOLIFY_URL/api/v1/version" || echo "Set COOLIFY_URL and COOLIFY_TOKEN"', [
         ("apps", "read", "List Coolify applications", 'curl -fsSL -H "Authorization: Bearer $COOLIFY_TOKEN" "$COOLIFY_URL/api/v1/applications"'),
         ("servers", "read", "List managed Coolify servers", 'curl -fsSL -H "Authorization: Bearer $COOLIFY_TOKEN" "$COOLIFY_URL/api/v1/servers"'),
         ("deploy", "mutate", "Trigger deployment for app UUID in target", 'curl -fsSL -H "Authorization: Bearer $COOLIFY_TOKEN" "$COOLIFY_URL/api/v1/deploy?uuid=$TAPY_TARGET"'),
         ("stop", "destructive", "Stop application UUID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $COOLIFY_TOKEN" "$COOLIFY_URL/api/v1/applications/$TAPY_TARGET/stop"'),
     ]),
    ("kamal", "kamal://", "cloud", "Kamal CLI driver for zero-downtime Docker app deployments", ["kamal"],
     "kamal version && kamal details", [
         ("details", "read", "Show running Kamal app and accessory containers", "kamal details"),
         ("logs", "read", "Show recent Kamal app logs", 'kamal app logs -n "${TAPY_PAYLOAD:-60}"'),
         ("deploy", "mutate", "Deploy current app via Kamal", "kamal deploy"),
         ("rollback", "mutate", "Roll back to version tag in payload", 'kamal rollback "$TAPY_PAYLOAD"'),
         ("remove", "destructive", "Remove Kamal app containers & proxy", "kamal remove -y"),
     ]),
    ("dokku", "dokku://", "cloud", "Dokku CLI/SSH PaaS driver for self-hosted apps, logs & scaling", ["dokku"],
     "dokku version && dokku apps:list", [
         ("apps", "read", "List Dokku apps", "dokku apps:list"),
         ("ps", "read", "Show process report for app in target", 'dokku ps:report "$TAPY_TARGET"'),
         ("logs", "read", "Read recent logs for app in target", 'dokku logs "$TAPY_TARGET" -n "${TAPY_PAYLOAD:-60}"'),
         ("restart", "mutate", "Restart app in target", 'dokku ps:restart "$TAPY_TARGET"'),
         ("destroy", "destructive", "Destroy Dokku app in target", 'dokku apps:destroy "$TAPY_TARGET" --force'),
     ]),
    ("surge", "surge://", "cloud", "Surge.sh static site publishing CLI driver", ["surge"],
     "surge whoami && surge list", [
         ("list", "read", "List published Surge projects", "surge list"),
         ("deploy", "mutate", "Publish directory in payload to domain in target", 'surge "${TAPY_PAYLOAD:-.}" "$TAPY_TARGET"'),
         ("teardown", "destructive", "Tear down published domain in target", 'surge teardown "$TAPY_TARGET"'),
     ]),
    ("firebase", "firebase://", "cloud", "Firebase CLI driver for projects, Hosting, Firestore & Functions", ["firebase"],
     "firebase --version && firebase projects:list", [
         ("projects", "read", "List Firebase projects", "firebase projects:list"),
         ("apps", "read", "List apps in current project", "firebase apps:list"),
         ("deploy", "mutate", "Deploy Firebase target (default hosting)", 'firebase deploy --only "${TAPY_PAYLOAD:-hosting}"'),
         ("firestore_delete", "destructive", "Delete Firestore collection path in target", 'firebase firestore:delete "$TAPY_TARGET" --recursive --force'),
     ]),

    # ── 2. Infrastructure, Containers & K8s Ecosystem (20) ───────────────────
    ("terraform", "tf://", "infra", "Terraform IaC driver with strict Read/Mutate/Destructive gates", ["terraform"],
     'terraform -chdir="${TAPY_TARGET:-.}" version && terraform -chdir="${TAPY_TARGET:-.}" workspace show', [
         ("validate", "read", "Validate Terraform configuration", 'terraform -chdir="${TAPY_TARGET:-.}" validate'),
         ("plan", "read", "Run read-only Terraform execution plan", 'terraform -chdir="${TAPY_TARGET:-.}" plan -no-color'),
         ("state_list", "read", "List resources in Terraform state", 'terraform -chdir="${TAPY_TARGET:-.}" state list'),
         ("apply", "mutate", "Apply Terraform plan (prompts [y/N])", 'terraform -chdir="${TAPY_TARGET:-.}" apply -auto-approve -no-color'),
         ("destroy", "destructive", "Destroy Terraform infrastructure in target dir", 'terraform -chdir="${TAPY_TARGET:-.}" destroy -auto-approve -no-color'),
     ]),
    ("opentofu", "tofu://", "infra", "OpenTofu open-source IaC driver for plan, state, apply & destroy", ["tofu"],
     'tofu -chdir="${TAPY_TARGET:-.}" version && tofu -chdir="${TAPY_TARGET:-.}" workspace show', [
         ("validate", "read", "Validate OpenTofu config", 'tofu -chdir="${TAPY_TARGET:-.}" validate'),
         ("plan", "read", "Run read-only OpenTofu plan", 'tofu -chdir="${TAPY_TARGET:-.}" plan -no-color'),
         ("state_list", "read", "List OpenTofu state resources", 'tofu -chdir="${TAPY_TARGET:-.}" state list'),
         ("apply", "mutate", "Apply OpenTofu plan", 'tofu -chdir="${TAPY_TARGET:-.}" apply -auto-approve -no-color'),
         ("destroy", "destructive", "Destroy OpenTofu resources", 'tofu -chdir="${TAPY_TARGET:-.}" destroy -auto-approve -no-color'),
     ]),
    ("pulumi", "pulumi://", "infra", "Pulumi IaC driver for stacks, previews, updates & destroys", ["pulumi"],
     "pulumi version && pulumi stack ls", [
         ("stacks", "read", "List Pulumi stacks", "pulumi stack ls"),
         ("preview", "read", "Preview infrastructure diff", "pulumi preview --non-interactive"),
         ("outputs", "read", "Read stack outputs", "pulumi stack output"),
         ("up", "mutate", "Deploy stack updates", "pulumi up --yes --non-interactive"),
         ("destroy", "destructive", "Destroy stack resources", "pulumi destroy --yes --non-interactive"),
     ]),
    ("ansible", "ansible://", "infra", "Ansible driver for inventory inspection, ping & playbook runs", ["ansible"],
     "ansible --version", [
         ("inventory", "read", "List inventory hosts graph", 'ansible-inventory --graph ${TAPY_TARGET:+-i "$TAPY_TARGET"}'),
         ("ping", "read", "Ping hosts in target group", 'ansible "${TAPY_TARGET:-all}" -m ping'),
         ("check", "read", "Dry-run playbook in payload (--check)", 'ansible-playbook --check "$TAPY_PAYLOAD"'),
         ("playbook", "mutate", "Run playbook in payload", 'ansible-playbook "$TAPY_PAYLOAD"'),
     ]),
    ("helm", "helm://", "infra", "Helm Kubernetes package manager driver for releases, history & rollbacks", ["helm"],
     "helm version --short && helm list -A", [
         ("list", "read", "List Helm releases across namespaces", "helm list -A"),
         ("status", "read", "Show status of release in target", 'helm status "$TAPY_TARGET"'),
         ("history", "read", "Show revision history for release in target", 'helm history "$TAPY_TARGET"'),
         ("rollback", "mutate", "Roll back release in target to revision in payload", 'helm rollback "$TAPY_TARGET" "${TAPY_PAYLOAD:-0}"'),
         ("uninstall", "destructive", "Uninstall Helm release in target", 'helm uninstall "$TAPY_TARGET"'),
     ]),
    ("argocd", "argocd://", "infra", "Argo CD GitOps driver for app sync status, diffs & rollbacks", ["argocd"],
     "argocd version --client && argocd app list", [
         ("apps", "read", "List Argo CD applications", "argocd app list"),
         ("diff", "read", "Show live vs Git diff for app in target", 'argocd app diff "$TAPY_TARGET"'),
         ("sync", "mutate", "Sync Argo CD app in target", 'argocd app sync "$TAPY_TARGET"'),
         ("rollback", "mutate", "Roll back app in target", 'argocd app rollback "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Argo CD app in target", 'argocd app delete "$TAPY_TARGET" --yes'),
     ]),
    ("flux", "flux://", "infra", "Flux CD GitOps driver for Kustomizations, HelmReleases & reconcile", ["flux"],
     "flux check --pre && flux get all -A", [
         ("get", "read", "List all Flux resources across namespaces", "flux get all -A"),
         ("logs", "read", "Show recent Flux controller logs", "flux logs --tail=60"),
         ("reconcile", "mutate", "Reconcile kustomization in target", 'flux reconcile kustomization "$TAPY_TARGET"'),
         ("suspend", "destructive", "Suspend kustomization in target", 'flux suspend kustomization "$TAPY_TARGET"'),
     ]),
    ("istioctl", "istio://", "infra", "Istio service mesh CLI driver for proxy status & config analysis", ["istioctl"],
     "istioctl version --short", [
         ("proxy_status", "read", "Check Envoy proxy sync status", "istioctl proxy-status"),
         ("analyze", "read", "Analyze mesh config for issues", "istioctl analyze --all-namespaces"),
         ("uninstall", "destructive", "Uninstall Istio control plane", "istioctl uninstall --purge -y"),
     ]),
    ("minikube", "minikube://", "infra", "Minikube local Kubernetes cluster driver", ["minikube"],
     "minikube status", [
         ("status", "read", "Show Minikube status", "minikube status"),
         ("services", "read", "List exposed Minikube services", "minikube service list"),
         ("start", "mutate", "Start Minikube cluster", "minikube start"),
         ("stop", "mutate", "Stop Minikube cluster", "minikube stop"),
         ("delete", "destructive", "Delete Minikube cluster", "minikube delete"),
     ]),
    ("kind", "kind://", "infra", "Kubernetes IN Docker (kind) local cluster driver", ["kind"],
     "kind version && kind get clusters", [
         ("clusters", "read", "List kind clusters", "kind get clusters"),
         ("nodes", "read", "List nodes for cluster in target", 'kind get nodes --name "${TAPY_TARGET:-kind}"'),
         ("create", "mutate", "Create kind cluster named in target", 'kind create cluster --name "${TAPY_TARGET:-kind}"'),
         ("delete", "destructive", "Delete kind cluster named in target", 'kind delete cluster --name "${TAPY_TARGET:-kind}"'),
     ]),
    ("k3d", "k3d://", "infra", "k3d lightweight Rancher K3s-in-Docker cluster driver", ["k3d"],
     "k3d version && k3d cluster list", [
         ("clusters", "read", "List k3d clusters", "k3d cluster list"),
         ("start", "mutate", "Start k3d cluster in target", 'k3d cluster start "$TAPY_TARGET"'),
         ("stop", "mutate", "Stop k3d cluster in target", 'k3d cluster stop "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete k3d cluster in target", 'k3d cluster delete "$TAPY_TARGET"'),
     ]),
    ("podman", "podman://", "infra", "Podman daemonless container & pod engine driver", ["podman"],
     "podman version --format '{{.Client.Version}}' && podman ps -a", [
         ("ps", "read", "List Podman containers", "podman ps -a"),
         ("pods", "read", "List Podman pods", "podman pod ps"),
         ("logs", "read", "Show container logs for target", 'podman logs --tail 80 "$TAPY_TARGET"'),
         ("restart", "mutate", "Restart container in target", 'podman restart "$TAPY_TARGET"'),
         ("rm", "destructive", "Force-remove container in target", 'podman rm -f "$TAPY_TARGET"'),
     ]),
    ("colima", "colima://", "infra", "Colima macOS/Linux container runtime VM driver", ["colima"],
     "colima list", [
         ("status", "read", "Show Colima VM status", "colima status"),
         ("list", "read", "List all Colima profiles", "colima list"),
         ("start", "mutate", "Start Colima VM", "colima start"),
         ("stop", "mutate", "Stop Colima VM", "colima stop"),
         ("delete", "destructive", "Delete Colima VM & disk", "colima delete --force"),
     ]),
    ("lima", "lima://", "infra", "Lima Linux virtual machines on macOS driver (limactl)", ["limactl"],
     "limactl list", [
         ("list", "read", "List Lima VMs", "limactl list"),
         ("start", "mutate", "Start Lima VM in target", 'limactl start "${TAPY_TARGET:-default}"'),
         ("stop", "mutate", "Stop Lima VM in target", 'limactl stop "${TAPY_TARGET:-default}"'),
         ("delete", "destructive", "Delete Lima VM in target", 'limactl delete --force "$TAPY_TARGET"'),
     ]),
    ("orbstack", "orb://", "infra", "OrbStack fast Docker & Linux VM driver for macOS", ["orb"],
     "orb status && orb list", [
         ("status", "read", "Show OrbStack status", "orb status"),
         ("list", "read", "List OrbStack Linux machines", "orb list"),
         ("start", "mutate", "Start OrbStack machine in target", 'orb start "$TAPY_TARGET"'),
         ("stop", "mutate", "Stop OrbStack machine in target", 'orb stop "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete OrbStack machine in target", 'orb delete -f "$TAPY_TARGET"'),
     ]),
    ("vagrant", "vagrant://", "infra", "HashiCorp Vagrant local VM environment driver", ["vagrant"],
     "vagrant global-status", [
         ("status", "read", "Show global Vagrant VM status", "vagrant global-status"),
         ("up", "mutate", "Boot Vagrant VM", "vagrant up"),
         ("halt", "mutate", "Halt Vagrant VM", "vagrant halt"),
         ("destroy", "destructive", "Destroy Vagrant VM", "vagrant destroy -f"),
     ]),
    ("packer", "packer://", "infra", "HashiCorp Packer machine image builder driver", ["packer"],
     "packer version", [
         ("validate", "read", "Validate Packer template in target", 'packer validate "${TAPY_TARGET:-.}"'),
         ("inspect", "read", "Inspect Packer template components", 'packer inspect "${TAPY_TARGET:-.}"'),
         ("build", "mutate", "Build machine image from template in target", 'packer build "${TAPY_TARGET:-.}"'),
     ]),
    ("nomad", "nomad://", "infra", "HashiCorp Nomad workload orchestrator driver", ["nomad"],
     "nomad status", [
         ("jobs", "read", "List Nomad jobs", "nomad job status"),
         ("nodes", "read", "List Nomad cluster nodes", "nomad node status"),
         ("plan", "read", "Dry-run Nomad job file in payload", 'nomad job plan "$TAPY_PAYLOAD"'),
         ("run", "mutate", "Deploy Nomad job file in payload", 'nomad job run "$TAPY_PAYLOAD"'),
         ("stop", "destructive", "Stop & purge Nomad job in target", 'nomad job stop -purge "$TAPY_TARGET"'),
     ]),
    ("consul", "consul://", "infra", "HashiCorp Consul service mesh & KV driver", ["consul"],
     "consul members", [
         ("members", "read", "List Consul cluster members", "consul members"),
         ("services", "read", "List registered Consul services", "consul catalog services"),
         ("kv_get", "read", "Read Consul KV key in target", 'consul kv get "$TAPY_TARGET"'),
         ("kv_put", "mutate", "Write payload to Consul KV key in target", 'consul kv put "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("kv_delete", "destructive", "Delete Consul KV key in target", 'consul kv delete "$TAPY_TARGET"'),
     ]),
    ("vault", "vault://", "infra", "HashiCorp Vault secrets engine driver (metadata & leases)", ["vault"],
     "vault status", [
         ("status", "read", "Show Vault seal and cluster status", "vault status"),
         ("mounts", "read", "List enabled secrets engines", "vault secrets list"),
         ("list", "read", "List secret keys at path in target", 'vault kv list "$TAPY_TARGET"'),
         ("metadata", "read", "Read secret metadata (without values) at path in target", 'vault kv metadata get "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete secret at path in target", 'vault kv delete "$TAPY_TARGET"'),
     ]),

    # ── 3. Databases, Warehouses & Vector Stores (18) ────────────────────────
    ("supabase", "supabase://", "data", "Supabase CLI driver for status, DB diffs, migrations & functions", ["supabase"],
     "supabase --version && supabase status 2>&1 | head -n 25", [
         ("status", "read", "Show local Supabase services & URLs", "supabase status"),
         ("db_diff", "read", "Preview schema diff against local database", "supabase db diff"),
         ("functions", "read", "List Supabase Edge Functions", "supabase functions list"),
         ("db_push", "mutate", "Push pending SQL migrations to linked project", "supabase db push"),
         ("db_reset", "destructive", "Reset local Supabase DB to clean seed state", "supabase db reset"),
     ]),
    ("neon", "neon://", "data", "Neon Serverless Postgres (neonctl) driver for branches & endpoints", ["neonctl"],
     "neonctl projects list", [
         ("projects", "read", "List Neon Postgres projects", "neonctl projects list"),
         ("branches", "read", "List branches for project ID in target", 'neonctl branches list --project-id "$TAPY_TARGET"'),
         ("create_branch", "mutate", "Create branch named in payload for project target", 'neonctl branches create --project-id "$TAPY_TARGET" --name "$TAPY_PAYLOAD"'),
         ("delete_branch", "destructive", "Delete branch ID in payload for project target", 'neonctl branches delete "$TAPY_PAYLOAD" --project-id "$TAPY_TARGET"'),
     ]),
    ("planetscale", "pscale://", "data", "PlanetScale (pscale) serverless MySQL driver for branches & deploy requests", ["pscale"],
     "pscale database list", [
         ("databases", "read", "List PlanetScale databases", "pscale database list"),
         ("branches", "read", "List branches for DB in target", 'pscale branch list "$TAPY_TARGET"'),
         ("deploy_requests", "read", "List open deploy requests for DB in target", 'pscale deploy-request list "$TAPY_TARGET"'),
         ("create_branch", "mutate", "Create branch named in payload on DB target", 'pscale branch create "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("delete_branch", "destructive", "Delete branch named in payload on DB target", 'pscale branch delete "$TAPY_TARGET" "$TAPY_PAYLOAD" --force'),
     ]),
    ("turso", "turso://", "data", "Turso libSQL edge database CLI driver", ["turso"],
     "turso db list", [
         ("databases", "read", "List Turso databases", "turso db list"),
         ("show", "read", "Show details for database in target", 'turso db show "$TAPY_TARGET"'),
         ("query", "read", "Run read query in payload on DB target", 'turso db shell "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("create", "mutate", "Create new Turso database named in target", 'turso db create "$TAPY_TARGET"'),
         ("destroy", "destructive", "Destroy Turso database named in target", 'turso db destroy "$TAPY_TARGET" --yes'),
     ]),
    ("cockroach", "crdb://", "data", "CockroachDB distributed SQL CLI driver", ["cockroach"],
     "cockroach version", [
         ("databases", "read", "Show databases via URL in target", 'cockroach sql --url "$TAPY_TARGET" -e "SHOW DATABASES;"'),
         ("tables", "read", "Show tables via URL in target", 'cockroach sql --url "$TAPY_TARGET" -e "SHOW TABLES;"'),
         ("query", "mutate", "Execute SQL in payload against URL in target", 'cockroach sql --url "$TAPY_TARGET" -e "$TAPY_PAYLOAD"'),
     ]),
    ("mongodb", "mongo://", "data", "MongoDB Shell (mongosh) driver for collections, stats & queries", ["mongosh"],
     'mongosh "${TAPY_TARGET:-mongodb://127.0.0.1:27017}" --quiet --eval "db.adminCommand({listDatabases:1}).databases.map(d=>d.name)"', [
         ("collections", "read", "List collections in target Mongo URI", 'mongosh "$TAPY_TARGET" --quiet --eval "db.getCollectionNames()"'),
         ("stats", "read", "Show database stats for target URI", 'mongosh "$TAPY_TARGET" --quiet --eval "db.stats()"'),
         ("eval", "mutate", "Evaluate mongosh JS snippet in payload", 'mongosh "$TAPY_TARGET" --quiet --eval "$TAPY_PAYLOAD"'),
         ("drop_collection", "destructive", "Drop collection named in payload", 'mongosh "$TAPY_TARGET" --quiet --eval "db.getCollection(process.env.TAPY_PAYLOAD).drop()"'),
     ]),
    ("clickhouse", "clickhouse://", "data", "ClickHouse analytical database CLI driver", ["clickhouse-client"],
     'clickhouse-client --host "${TAPY_TARGET:-127.0.0.1}" --query "SELECT version()"', [
         ("tables", "read", "List tables in ClickHouse", 'clickhouse-client --host "${TAPY_TARGET:-127.0.0.1}" --query "SHOW TABLES"'),
         ("query", "read", "Run SELECT query in payload", 'clickhouse-client --host "${TAPY_TARGET:-127.0.0.1}" --query "$TAPY_PAYLOAD"'),
         ("exec", "mutate", "Execute DDL/DML statement in payload", 'clickhouse-client --host "${TAPY_TARGET:-127.0.0.1}" --query "$TAPY_PAYLOAD"'),
     ]),
    ("snowflake", "snowflake://", "data", "Snowflake CLI (snow) driver for warehouses, databases & SQL", ["snow"],
     "snow --version && snow connection list", [
         ("warehouses", "read", "Show Snowflake warehouses", 'snow sql -q "SHOW WAREHOUSES;"'),
         ("databases", "read", "Show Snowflake databases", 'snow sql -q "SHOW DATABASES;"'),
         ("query", "read", "Run SQL query in payload", 'snow sql -q "$TAPY_PAYLOAD"'),
         ("exec", "mutate", "Run mutating SQL statement in payload", 'snow sql -q "$TAPY_PAYLOAD"'),
     ]),
    ("bigquery", "bq://", "data", "Google BigQuery (bq) data warehouse CLI driver", ["bq"],
     "bq ls", [
         ("datasets", "read", "List BigQuery datasets", "bq ls"),
         ("tables", "read", "List tables in dataset target", 'bq ls "$TAPY_TARGET"'),
         ("query", "read", "Run Standard SQL query in payload (dry/read)", 'bq query --use_legacy_sql=false --max_rows=50 "$TAPY_PAYLOAD"'),
         ("rm_table", "destructive", "Delete BigQuery table in target", 'bq rm -f -t "$TAPY_TARGET"'),
     ]),
    ("elasticsearch", "es://", "data", "Elasticsearch REST API driver for cluster health, indices & search", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9200}/_cluster/health?pretty"', [
         ("health", "read", "Show cluster health", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9200}/_cluster/health?pretty"'),
         ("indices", "read", "List Elasticsearch indices", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9200}/_cat/indices?v"'),
         ("search", "read", "Search index in payload (query string)", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9200}/${TAPY_PAYLOAD:-_search}?size=10"'),
         ("delete_index", "destructive", "Delete index named in payload", 'curl -fsSL -X DELETE "http://${TAPY_TARGET:-127.0.0.1:9200}/$TAPY_PAYLOAD"'),
     ]),
    ("meilisearch", "meili://", "data", "Meilisearch REST API driver for indexes, stats & instant search", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:7700}/health"', [
         ("indexes", "read", "List Meilisearch indexes", 'curl -fsSL ${MEILI_MASTER_KEY:+-H "Authorization: Bearer $MEILI_MASTER_KEY"} "http://${TAPY_TARGET:-127.0.0.1:7700}/indexes"'),
         ("stats", "read", "Show Meilisearch stats", 'curl -fsSL ${MEILI_MASTER_KEY:+-H "Authorization: Bearer $MEILI_MASTER_KEY"} "http://${TAPY_TARGET:-127.0.0.1:7700}/stats"'),
         ("delete_index", "destructive", "Delete index UID in payload", 'curl -fsSL -X DELETE ${MEILI_MASTER_KEY:+-H "Authorization: Bearer $MEILI_MASTER_KEY"} "http://${TAPY_TARGET:-127.0.0.1:7700}/indexes/$TAPY_PAYLOAD"'),
     ]),
    ("qdrant", "qdrant://", "data", "Qdrant vector database REST API driver for collections & snapshots", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:6333}/collections"', [
         ("collections", "read", "List Qdrant vector collections", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:6333}/collections"'),
         ("info", "read", "Inspect collection named in payload", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:6333}/collections/$TAPY_PAYLOAD"'),
         ("snapshot", "mutate", "Create snapshot for collection in payload", 'curl -fsSL -X POST "http://${TAPY_TARGET:-127.0.0.1:6333}/collections/$TAPY_PAYLOAD/snapshots"'),
         ("delete_collection", "destructive", "Delete vector collection in payload", 'curl -fsSL -X DELETE "http://${TAPY_TARGET:-127.0.0.1:6333}/collections/$TAPY_PAYLOAD"'),
     ]),
    ("chroma", "chroma://", "data", "ChromaDB vector database REST API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/api/v1/heartbeat"', [
         ("heartbeat", "read", "Check Chroma server heartbeat", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/api/v1/heartbeat"'),
         ("collections", "read", "List Chroma collections", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/api/v1/collections"'),
         ("delete_collection", "destructive", "Delete collection named in payload", 'curl -fsSL -X DELETE "http://${TAPY_TARGET:-127.0.0.1:8000}/api/v1/collections/$TAPY_PAYLOAD"'),
     ]),
    ("etcd", "etcd://", "data", "etcd distributed key-value store (etcdctl) driver", ["etcdctl"],
     "etcdctl endpoint status --write-out=table", [
         ("health", "read", "Check etcd endpoint health", "etcdctl endpoint health"),
         ("get", "read", "Read etcd key in target", 'etcdctl get "$TAPY_TARGET"'),
         ("put", "mutate", "Write payload to etcd key in target", 'etcdctl put "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("del", "destructive", "Delete etcd key in target", 'etcdctl del "$TAPY_TARGET"'),
     ]),
    ("memcached", "memcached://", "data", "Memcached TCP stats & flush driver", ["nc"],
     'printf "stats\\r\\nquit\\r\\n" | nc -w 2 "${TAPY_TARGET:-127.0.0.1}" 11211 | head -n 20', [
         ("stats", "read", "Read Memcached server stats", 'printf "stats\\r\\nquit\\r\\n" | nc -w 2 "${TAPY_TARGET:-127.0.0.1}" 11211'),
         ("get", "read", "Get Memcached key in payload", 'printf "get %s\\r\\nquit\\r\\n" "$TAPY_PAYLOAD" | nc -w 2 "${TAPY_TARGET:-127.0.0.1}" 11211'),
         ("flush_all", "destructive", "Flush all Memcached items", 'printf "flush_all\\r\\nquit\\r\\n" | nc -w 2 "${TAPY_TARGET:-127.0.0.1}" 11211'),
     ]),
    ("neo4j", "neo4j://", "data", "Neo4j graph database (cypher-shell) driver", ["cypher-shell"],
     'cypher-shell -a "${TAPY_TARGET:-bolt://localhost:7687}" "CALL dbms.components() YIELD name, versions RETURN name, versions;"', [
         ("labels", "read", "List node labels in graph", 'cypher-shell -a "${TAPY_TARGET:-bolt://localhost:7687}" "CALL db.labels();"'),
         ("query", "read", "Run read Cypher query in payload", 'cypher-shell -a "${TAPY_TARGET:-bolt://localhost:7687}" "$TAPY_PAYLOAD"'),
         ("write", "mutate", "Run mutating Cypher query in payload", 'cypher-shell -a "${TAPY_TARGET:-bolt://localhost:7687}" "$TAPY_PAYLOAD"'),
     ]),
    ("cassandra", "cassandra://", "data", "Apache Cassandra (cqlsh) wide-column DB driver", ["cqlsh"],
     'cqlsh "${TAPY_TARGET:-127.0.0.1}" -e "DESCRIBE KEYSPACES;"', [
         ("keyspaces", "read", "List Cassandra keyspaces", 'cqlsh "${TAPY_TARGET:-127.0.0.1}" -e "DESCRIBE KEYSPACES;"'),
         ("query", "read", "Run CQL query in payload", 'cqlsh "${TAPY_TARGET:-127.0.0.1}" -e "$TAPY_PAYLOAD"'),
         ("exec", "mutate", "Execute mutating CQL statement in payload", 'cqlsh "${TAPY_TARGET:-127.0.0.1}" -e "$TAPY_PAYLOAD"'),
     ]),
    ("valkey", "valkey://", "data", "Valkey high-performance Redis-compatible CLI driver", ["valkey-cli"],
     'valkey-cli -h "${TAPY_TARGET:-127.0.0.1}" ping', [
         ("info", "read", "Show Valkey server info", 'valkey-cli -h "${TAPY_TARGET:-127.0.0.1}" info server'),
         ("get", "read", "Get Valkey key in payload", 'valkey-cli -h "${TAPY_TARGET:-127.0.0.1}" get "$TAPY_PAYLOAD"'),
         ("flushall", "destructive", "Flush all Valkey databases", 'valkey-cli -h "${TAPY_TARGET:-127.0.0.1}" flushall'),
     ]),

    # ── 4. Queues, Streaming & Workflows (10) ────────────────────────────────
    ("kafka", "kafka://", "streaming", "Apache Kafka (kcat) broker metadata, topic tail & produce driver", ["kcat"],
     'kcat -b "${TAPY_TARGET:-localhost:9092}" -L | head -n 30', [
         ("metadata", "read", "List Kafka brokers & topics", 'kcat -b "${TAPY_TARGET:-localhost:9092}" -L'),
         ("consume", "read", "Read last 10 messages from topic in payload", 'kcat -b "${TAPY_TARGET:-localhost:9092}" -C -t "$TAPY_PAYLOAD" -o -10 -e'),
         ("produce", "mutate", "Produce message (format: topic:msg) in payload", 'printf "%s\\n" "${TAPY_PAYLOAD#*:}" | kcat -b "${TAPY_TARGET:-localhost:9092}" -P -t "${TAPY_PAYLOAD%%:*}"'),
     ]),
    ("nats", "nats://", "streaming", "NATS messaging & JetStream CLI driver", ["nats"],
     "nats server check connection && nats stream ls", [
         ("streams", "read", "List JetStream streams", "nats stream ls"),
         ("consumers", "read", "List consumers for stream in target", 'nats consumer ls "$TAPY_TARGET"'),
         ("pub", "mutate", "Publish payload to subject in target", 'nats pub "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("purge", "destructive", "Purge JetStream stream in target", 'nats stream purge "$TAPY_TARGET" -f'),
     ]),
    ("rabbitmq", "amqp://", "streaming", "RabbitMQ management CLI (rabbitmqadmin) driver", ["rabbitmqadmin"],
     "rabbitmqadmin list queues name messages consumers", [
         ("queues", "read", "List RabbitMQ queues & message depth", "rabbitmqadmin list queues name messages consumers"),
         ("exchanges", "read", "List RabbitMQ exchanges", "rabbitmqadmin list exchanges name type"),
         ("publish", "mutate", "Publish payload to routing key in target", 'rabbitmqadmin publish routing_key="$TAPY_TARGET" payload="$TAPY_PAYLOAD"'),
         ("purge_queue", "destructive", "Purge all messages in queue target", 'rabbitmqadmin purge queue name="$TAPY_TARGET"'),
     ]),
    ("temporal", "temporal://", "streaming", "Temporal durable workflow execution CLI driver", ["temporal"],
     "temporal workflow list --limit 15", [
         ("workflows", "read", "List recent Temporal workflow executions", "temporal workflow list --limit 20"),
         ("describe", "read", "Describe workflow ID in target", 'temporal workflow describe -w "$TAPY_TARGET"'),
         ("signal", "mutate", "Send signal name in payload to workflow ID target", 'temporal workflow signal -w "$TAPY_TARGET" --name "$TAPY_PAYLOAD"'),
         ("terminate", "destructive", "Terminate workflow ID in target", 'temporal workflow terminate -w "$TAPY_TARGET" --reason "tapy act"'),
     ]),
    ("airflow", "airflow://", "streaming", "Apache Airflow CLI driver for DAGs, runs & triggers", ["airflow"],
     "airflow dags list", [
         ("dags", "read", "List Airflow DAGs", "airflow dags list"),
         ("runs", "read", "List recent runs for DAG ID in target", 'airflow dags list-runs -d "$TAPY_TARGET"'),
         ("trigger", "mutate", "Trigger DAG ID in target", 'airflow dags trigger "$TAPY_TARGET"'),
         ("pause", "mutate", "Pause DAG ID in target", 'airflow dags pause "$TAPY_TARGET"'),
     ]),
    ("prefect", "prefect://", "streaming", "Prefect workflow orchestration CLI driver", ["prefect"],
     "prefect version && prefect deployment ls", [
         ("deployments", "read", "List Prefect deployments", "prefect deployment ls"),
         ("runs", "read", "List recent Prefect flow runs", "prefect flow-run ls --limit 15"),
         ("run", "mutate", "Trigger deployment name in target", 'prefect deployment run "$TAPY_TARGET"'),
     ]),
    ("dagster", "dagster://", "streaming", "Dagster data orchestration CLI driver", ["dagster"],
     "dagster --version", [
         ("jobs", "read", "List Dagster jobs", "dagster job list"),
         ("assets", "read", "List Dagster software-defined assets", "dagster asset list"),
         ("execute", "mutate", "Execute Dagster job named in target", 'dagster job execute -j "$TAPY_TARGET"'),
     ]),
    ("inngest", "inngest://", "streaming", "Inngest event-driven background jobs CLI driver", ["inngest-cli"],
     "inngest-cli version", [
         ("version", "read", "Show Inngest CLI version", "inngest-cli version"),
         ("dev", "mutate", "Start local Inngest dev server", "inngest-cli dev"),
     ]),
    ("upstash", "upstash://", "streaming", "Upstash Serverless Redis REST API driver", ["curl", "$UPSTASH_REDIS_REST_URL", "$UPSTASH_REDIS_REST_TOKEN"],
     'test -n "$UPSTASH_REDIS_REST_URL" && curl -fsSL -H "Authorization: Bearer $UPSTASH_REDIS_REST_TOKEN" "$UPSTASH_REDIS_REST_URL/ping" || echo "Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN"', [
         ("get", "read", "Get key in target from Upstash Redis", 'curl -fsSL -H "Authorization: Bearer $UPSTASH_REDIS_REST_TOKEN" "$UPSTASH_REDIS_REST_URL/get/$TAPY_TARGET"'),
         ("set", "mutate", "Set key in target to payload value", 'curl -fsSL -X POST -H "Authorization: Bearer $UPSTASH_REDIS_REST_TOKEN" "$UPSTASH_REDIS_REST_URL/set/$TAPY_TARGET/$TAPY_PAYLOAD"'),
         ("del", "destructive", "Delete key in target from Upstash Redis", 'curl -fsSL -X POST -H "Authorization: Bearer $UPSTASH_REDIS_REST_TOKEN" "$UPSTASH_REDIS_REST_URL/del/$TAPY_TARGET"'),
     ]),
    ("celery", "celery://", "streaming", "Celery distributed Python task queue inspection driver", ["celery"],
     'celery -A "${TAPY_TARGET:-app}" inspect ping', [
         ("active", "read", "Inspect active Celery tasks", 'celery -A "${TAPY_TARGET:-app}" inspect active'),
         ("stats", "read", "Inspect Celery worker stats", 'celery -A "${TAPY_TARGET:-app}" inspect stats'),
         ("purge", "destructive", "Purge all waiting Celery tasks", 'celery -A "${TAPY_TARGET:-app}" purge -f'),
     ]),

    # ── 5. Version Control, CI/CD & Package Registries (16) ──────────────────
    ("gitlab", "glab://", "code", "GitLab CLI (glab) driver for MRs, CI pipelines & issues", ["glab"],
     "glab auth status", [
         ("mrs", "read", "List open GitLab merge requests", "glab mr list"),
         ("issues", "read", "List open GitLab issues", "glab issue list"),
         ("ci", "read", "Show latest GitLab CI pipeline status", "glab ci status"),
         ("merge", "mutate", "Merge MR ID in target", 'glab mr merge "$TAPY_TARGET"'),
     ]),
    ("gitea", "tea://", "code", "Gitea/Forgejo CLI (tea) driver for PRs, issues & releases", ["tea"],
     "tea logins list", [
         ("prs", "read", "List open pull requests", "tea pulls ls"),
         ("issues", "read", "List open issues", "tea issues ls"),
         ("releases", "read", "List repository releases", "tea releases ls"),
     ]),
    ("bitbucket", "bb://", "code", "Bitbucket Cloud REST API driver for repos & pull requests", ["curl", "$BITBUCKET_TOKEN"],
     'test -n "$BITBUCKET_TOKEN" && curl -fsSL -H "Authorization: Bearer $BITBUCKET_TOKEN" "https://api.bitbucket.org/2.0/user" | head -c 400 || echo "Set BITBUCKET_TOKEN"', [
         ("prs", "read", "List open PRs for workspace/repo in target", 'curl -fsSL -H "Authorization: Bearer $BITBUCKET_TOKEN" "https://api.bitbucket.org/2.0/repositories/$TAPY_TARGET/pullrequests"'),
         ("pipelines", "read", "List pipelines for workspace/repo in target", 'curl -fsSL -H "Authorization: Bearer $BITBUCKET_TOKEN" "https://api.bitbucket.org/2.0/repositories/$TAPY_TARGET/pipelines/?pagelen=10"'),
     ]),
    ("circleci", "circleci://", "code", "CircleCI CLI & API driver for config validation & pipelines", ["circleci"],
     "circleci version", [
         ("validate", "read", "Validate .circleci/config.yml", "circleci config validate"),
         ("pipelines", "read", "List recent pipelines for org/repo in target", 'curl -fsSL -H "Circle-Token: $CIRCLE_TOKEN" "https://circleci.com/api/v2/project/gh/$TAPY_TARGET/pipeline" | head -c 1200'),
     ]),
    ("buildkite", "buildkite://", "code", "Buildkite REST API driver for pipelines, builds & rebuilds", ["curl", "$BUILDKITE_TOKEN"],
     'test -n "$BUILDKITE_TOKEN" && curl -fsSL -H "Authorization: Bearer $BUILDKITE_TOKEN" "https://api.buildkite.com/v2/user" || echo "Set BUILDKITE_TOKEN"', [
         ("builds", "read", "List recent builds for org in target", 'curl -fsSL -H "Authorization: Bearer $BUILDKITE_TOKEN" "https://api.buildkite.com/v2/organizations/$TAPY_TARGET/builds?per_page=10"'),
         ("pipelines", "read", "List pipelines for org in target", 'curl -fsSL -H "Authorization: Bearer $BUILDKITE_TOKEN" "https://api.buildkite.com/v2/organizations/$TAPY_TARGET/pipelines"'),
     ]),
    ("jenkins", "jenkins://", "code", "Jenkins REST API driver for job status & triggering builds", ["curl", "$JENKINS_URL", "$JENKINS_AUTH"],
     'test -n "$JENKINS_URL" && curl -fsSL -u "$JENKINS_AUTH" "$JENKINS_URL/api/json?tree=jobs[name,color]" || echo "Set JENKINS_URL and JENKINS_AUTH"', [
         ("jobs", "read", "List Jenkins jobs and build colors", 'curl -fsSL -u "$JENKINS_AUTH" "$JENKINS_URL/api/json?tree=jobs[name,color]"'),
         ("last_build", "read", "Read last build status for job in target", 'curl -fsSL -u "$JENKINS_AUTH" "$JENKINS_URL/job/$TAPY_TARGET/lastBuild/api/json"'),
         ("build", "mutate", "Trigger build for job in target", 'curl -fsSL -X POST -u "$JENKINS_AUTH" "$JENKINS_URL/job/$TAPY_TARGET/build"'),
     ]),
    ("dagger", "dagger://", "code", "Dagger programmable CI/CD engine CLI driver", ["dagger"],
     "dagger version", [
         ("functions", "read", "Inspect callable Dagger module functions", "dagger functions"),
         ("call", "mutate", "Run Dagger function in payload", 'dagger call $TAPY_PAYLOAD'),
     ]),
    ("earthly", "earthly://", "code", "Earthly containerized build pipeline CLI driver", ["earthly"],
     "earthly --version", [
         ("ls", "read", "List Earthfile targets", "earthly ls"),
         ("run", "mutate", "Run Earthfile target in target (e.g. +build)", 'earthly "$TAPY_TARGET"'),
     ]),
    ("npm", "npm://", "code", "npm Node.js package registry & audit CLI driver", ["npm"],
     "npm --version && npm whoami 2>/dev/null || true", [
         ("outdated", "read", "Check outdated npm dependencies", "npm outdated || true"),
         ("audit", "read", "Run npm security vulnerability audit", "npm audit --omit=dev || true"),
         ("view", "read", "Inspect package metadata on npm registry", 'npm view "$TAPY_TARGET" version description license'),
         ("publish", "destructive", "Publish current package to npm registry", "npm publish"),
     ]),
    ("pnpm", "pnpm://", "code", "pnpm fast workspace package manager driver", ["pnpm"],
     "pnpm --version", [
         ("outdated", "read", "List outdated packages", "pnpm outdated || true"),
         ("audit", "read", "Run pnpm security audit", "pnpm audit || true"),
         ("install", "mutate", "Install workspace dependencies", "pnpm install"),
         ("prune", "destructive", "Prune unreferenced pnpm store packages", "pnpm store prune"),
     ]),
    ("yarn", "yarn://", "code", "Yarn package manager CLI driver", ["yarn"],
     "yarn --version", [
         ("info", "read", "Show package info for target", 'yarn info "$TAPY_TARGET" --json | head -c 1000'),
         ("install", "mutate", "Install dependencies with Yarn", "yarn install"),
     ]),
    ("cargo", "cargo://", "code", "Rust Cargo package, test & clippy CLI driver", ["cargo"],
     "cargo --version && rustc --version", [
         ("check", "read", "Type-check Rust workspace", "cargo check"),
         ("test", "read", "Run Rust unit tests", "cargo test --quiet"),
         ("tree", "read", "Inspect Cargo dependency tree", "cargo tree --depth 2"),
         ("publish", "destructive", "Publish crate to crates.io", "cargo publish"),
     ]),
    ("pypi", "pypi://", "code", "PyPI JSON API & twine release metadata driver", ["curl"],
     'curl -fsSL "https://pypi.org/pypi/${TAPY_TARGET:-requests}/json" | python3 -c "import sys,json; d=json.load(sys.stdin)[\"info\"]; print(d[\"name\"], d[\"version\"], d[\"summary\"])"', [
         ("info", "read", "Inspect latest PyPI package release info for target", 'curl -fsSL "https://pypi.org/pypi/$TAPY_TARGET/json" | python3 -c "import sys,json; d=json.load(sys.stdin)[\"info\"]; print(d[\"name\"], d[\"version\"], d[\"license\"], d[\"summary\"])"'),
         ("upload", "destructive", "Upload dist/* to PyPI with twine", "twine upload dist/*"),
     ]),
    ("homebrew", "brew://", "code", "Homebrew package & service manager CLI driver", ["brew"],
     "brew --version && brew list --formula | wc -l", [
         ("outdated", "read", "List outdated Homebrew formulae & casks", "brew outdated"),
         ("services", "read", "List Homebrew background services", "brew services list"),
         ("install", "mutate", "Install Homebrew formula in target", 'brew install "$TAPY_TARGET"'),
         ("upgrade", "mutate", "Upgrade Homebrew formula in target", 'brew upgrade "$TAPY_TARGET"'),
         ("uninstall", "destructive", "Uninstall Homebrew formula in target", 'brew uninstall "$TAPY_TARGET"'),
     ]),
    ("nix", "nix://", "code", "Nix reproducible package & flake CLI driver", ["nix"],
     "nix --version", [
         ("flake_show", "read", "Inspect flake outputs in target dir", 'nix flake show "${TAPY_TARGET:-.}"'),
         ("flake_check", "read", "Run flake checks", 'nix flake check "${TAPY_TARGET:-.}"'),
         ("gc", "destructive", "Garbage-collect unreachable Nix store paths", "nix-collect-garbage -d"),
     ]),
    ("jj", "jj://", "code", "Jujutsu (jj) next-gen VCS driver for status, log & undo", ["jj"],
     "jj --version && jj status", [
         ("status", "read", "Show Jujutsu working-copy status", "jj status"),
         ("log", "read", "Show Jujutsu commit graph", "jj log --limit 15"),
         ("diff", "read", "Show current Jujutsu diff", "jj diff"),
         ("undo", "mutate", "Undo last Jujutsu operation", "jj undo"),
     ]),

    # ── 6. Issue Tracking, Docs & Project Management (14) ────────────────────
    ("linear", "linear://", "issues", "Linear GraphQL API driver for teams, issues & comments", ["curl", "$LINEAR_API_KEY"],
     'test -n "$LINEAR_API_KEY" && curl -fsSL -X POST https://api.linear.app/graphql -H "Authorization: $LINEAR_API_KEY" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ viewer { name email } teams { nodes { key name } } }\\"}" || echo "Set LINEAR_API_KEY"', [
         ("issues", "read", "List recent open Linear issues", 'curl -fsSL -X POST https://api.linear.app/graphql -H "Authorization: $LINEAR_API_KEY" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ issues(first: 15) { nodes { identifier title state { name } priority } } }\\"}"'),
         ("search", "read", "Search Linear issues by payload", 'curl -fsSL -X POST https://api.linear.app/graphql -H "Authorization: $LINEAR_API_KEY" -H "Content-Type: application/json" --data-binary "$(python3 -c "import json,os; q=os.environ.get(\\"TAPY_PAYLOAD\\",\\"\\"); print(json.dumps({\\"query\\":\\"query($q:String!){ issueSearch(query:$q, first:10){ nodes{ identifier title state{name} } } }\\",\\"variables\\":{\\"q\\":q}}))")"'),
         ("comment", "mutate", "Add comment in payload to issue ID in target", 'curl -fsSL -X POST https://api.linear.app/graphql -H "Authorization: $LINEAR_API_KEY" -H "Content-Type: application/json" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"query\\":\\"mutation($id:String!,$body:String!){ commentCreate(input:{issueId:$id,body:$body}){ success } }\\",\\"variables\\":{\\"id\\":os.environ[\\"TAPY_TARGET\\"],\\"body\\":os.environ[\\"TAPY_PAYLOAD\\"]}}))" )"'),
     ]),
    ("jira", "jira://", "issues", "Jira REST API driver for reading, JQL search & comments", ["curl", "$JIRA_BASE_URL", "$JIRA_AUTH"],
     'test -n "$JIRA_BASE_URL" && curl -fsSL -u "$JIRA_AUTH" "$JIRA_BASE_URL/rest/api/3/myself" | head -c 400 || echo "Set JIRA_BASE_URL and JIRA_AUTH"', [
         ("get", "read", "Fetch Jira issue details by key in target", 'curl -fsSL -u "$JIRA_AUTH" "$JIRA_BASE_URL/rest/api/3/issue/$TAPY_TARGET?fields=summary,status,assignee,priority"'),
         ("search", "read", "Run JQL search in payload", 'curl -fsSL -G -u "$JIRA_AUTH" "$JIRA_BASE_URL/rest/api/3/search/jql" --data-urlencode "jql=${TAPY_PAYLOAD:-updated >= -7d ORDER BY updated DESC}" --data-urlencode "maxResults=10"'),
         ("comment", "mutate", "Post comment in payload to issue key in target", 'curl -fsSL -X POST -u "$JIRA_AUTH" -H "Content-Type: application/json" "$JIRA_BASE_URL/rest/api/3/issue/$TAPY_TARGET/comment" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"body\\":{\\"type\\":\\"doc\\",\\"version\\":1,\\"content\\":[{\\"type\\":\\"paragraph\\",\\"content\\":[{\\"type\\":\\"text\\",\\"text\\":os.environ[\\"TAPY_PAYLOAD\\"]}]}]}}))" )"'),
     ]),
    ("notion", "notion://", "issues", "Notion REST API driver for searching & reading pages and databases", ["curl", "$NOTION_TOKEN"],
     'test -n "$NOTION_TOKEN" && curl -fsSL -H "Authorization: Bearer $NOTION_TOKEN" -H "Notion-Version: 2022-06-28" "https://api.notion.com/v1/users/me" || echo "Set NOTION_TOKEN"', [
         ("search", "read", "Search Notion pages & databases by payload", 'curl -fsSL -X POST -H "Authorization: Bearer $NOTION_TOKEN" -H "Notion-Version: 2022-06-28" -H "Content-Type: application/json" -d "{\\"query\\":\\"$TAPY_PAYLOAD\\",\\"page_size\\":10}" "https://api.notion.com/v1/search"'),
         ("page", "read", "Read Notion page metadata for ID in target", 'curl -fsSL -H "Authorization: Bearer $NOTION_TOKEN" -H "Notion-Version: 2022-06-28" "https://api.notion.com/v1/pages/$TAPY_TARGET"'),
         ("blocks", "read", "Read child blocks of page ID in target", 'curl -fsSL -H "Authorization: Bearer $NOTION_TOKEN" -H "Notion-Version: 2022-06-28" "https://api.notion.com/v1/blocks/$TAPY_TARGET/children?page_size=25"'),
     ]),
    ("confluence", "confluence://", "issues", "Atlassian Confluence REST API driver for spaces & wiki search", ["curl", "$CONFLUENCE_URL", "$CONFLUENCE_AUTH"],
     'test -n "$CONFLUENCE_URL" && curl -fsSL -u "$CONFLUENCE_AUTH" "$CONFLUENCE_URL/wiki/api/v2/spaces?limit=10" | head -c 500 || echo "Set CONFLUENCE_URL and CONFLUENCE_AUTH"', [
         ("spaces", "read", "List Confluence spaces", 'curl -fsSL -u "$CONFLUENCE_AUTH" "$CONFLUENCE_URL/wiki/api/v2/spaces?limit=20"'),
         ("page", "read", "Read Confluence page ID in target", 'curl -fsSL -u "$CONFLUENCE_AUTH" "$CONFLUENCE_URL/wiki/api/v2/pages/$TAPY_TARGET?body-format=storage"'),
     ]),
    ("trello", "trello://", "issues", "Trello REST API driver for boards, lists & cards", ["curl", "$TRELLO_KEY", "$TRELLO_TOKEN"],
     'test -n "$TRELLO_KEY" && curl -fsSL "https://api.trello.com/1/members/me/boards?fields=name,id&key=$TRELLO_KEY&token=$TRELLO_TOKEN" || echo "Set TRELLO_KEY and TRELLO_TOKEN"', [
         ("boards", "read", "List Trello boards", 'curl -fsSL "https://api.trello.com/1/members/me/boards?fields=name,id&key=$TRELLO_KEY&token=$TRELLO_TOKEN"'),
         ("cards", "read", "List cards on board ID in target", 'curl -fsSL "https://api.trello.com/1/boards/$TAPY_TARGET/cards?fields=name,idList&key=$TRELLO_KEY&token=$TRELLO_TOKEN"'),
         ("add_card", "mutate", "Add card named in payload to list ID in target", 'curl -fsSL -X POST "https://api.trello.com/1/cards?idList=$TAPY_TARGET&key=$TRELLO_KEY&token=$TRELLO_TOKEN" --data-urlencode "name=$TAPY_PAYLOAD"'),
     ]),
    ("asana", "asana://", "issues", "Asana REST API driver for projects, tasks & completions", ["curl", "$ASANA_TOKEN"],
     'test -n "$ASANA_TOKEN" && curl -fsSL -H "Authorization: Bearer $ASANA_TOKEN" "https://app.asana.com/api/1.0/users/me" || echo "Set ASANA_TOKEN"', [
         ("projects", "read", "List Asana projects", 'curl -fsSL -H "Authorization: Bearer $ASANA_TOKEN" "https://app.asana.com/api/1.0/projects?limit=20"'),
         ("tasks", "read", "List tasks in project GID target", 'curl -fsSL -H "Authorization: Bearer $ASANA_TOKEN" "https://app.asana.com/api/1.0/projects/$TAPY_TARGET/tasks?limit=25"'),
         ("complete", "mutate", "Mark task GID in target completed", 'curl -fsSL -X PUT -H "Authorization: Bearer $ASANA_TOKEN" -H "Content-Type: application/json" -d "{\\"data\\":{\\"completed\\":true}}" "https://app.asana.com/api/1.0/tasks/$TAPY_TARGET"'),
     ]),
    ("clickup", "clickup://", "issues", "ClickUp REST API driver for workspaces, lists & tasks", ["curl", "$CLICKUP_TOKEN"],
     'test -n "$CLICKUP_TOKEN" && curl -fsSL -H "Authorization: $CLICKUP_TOKEN" "https://api.clickup.com/api/v2/team" | head -c 500 || echo "Set CLICKUP_TOKEN"', [
         ("teams", "read", "List ClickUp workspaces", 'curl -fsSL -H "Authorization: $CLICKUP_TOKEN" "https://api.clickup.com/api/v2/team"'),
         ("tasks", "read", "List tasks in ClickUp list ID target", 'curl -fsSL -H "Authorization: $CLICKUP_TOKEN" "https://api.clickup.com/api/v2/list/$TAPY_TARGET/task"'),
     ]),
    ("monday", "monday://", "issues", "Monday.com GraphQL API driver for boards & items", ["curl", "$MONDAY_TOKEN"],
     'test -n "$MONDAY_TOKEN" && curl -fsSL -X POST -H "Authorization: $MONDAY_TOKEN" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ me { name email } }\\"}" "https://api.monday.com/v2" || echo "Set MONDAY_TOKEN"', [
         ("boards", "read", "List Monday.com boards", 'curl -fsSL -X POST -H "Authorization: $MONDAY_TOKEN" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ boards(limit:15) { id name } }\\"}" "https://api.monday.com/v2"'),
     ]),
    ("shortcut", "shortcut://", "issues", "Shortcut (Clubhouse) REST API driver for epics & stories", ["curl", "$SHORTCUT_TOKEN"],
     'test -n "$SHORTCUT_TOKEN" && curl -fsSL -H "Shortcut-Token: $SHORTCUT_TOKEN" "https://api.app.shortcut.com/api/v3/member" | head -c 400 || echo "Set SHORTCUT_TOKEN"', [
         ("search", "read", "Search Shortcut stories by query in payload", 'curl -fsSL -G -H "Shortcut-Token: $SHORTCUT_TOKEN" "https://api.app.shortcut.com/api/v3/search/stories" --data-urlencode "query=${TAPY_PAYLOAD:-is:story}" --data-urlencode "page_size=10"'),
         ("story", "read", "Fetch Shortcut story ID in target", 'curl -fsSL -H "Shortcut-Token: $SHORTCUT_TOKEN" "https://api.app.shortcut.com/api/v3/stories/$TAPY_TARGET"'),
     ]),
    ("airtable", "airtable://", "issues", "Airtable REST API driver for bases, schemas & table records", ["curl", "$AIRTABLE_TOKEN"],
     'test -n "$AIRTABLE_TOKEN" && curl -fsSL -H "Authorization: Bearer $AIRTABLE_TOKEN" "https://api.airtable.com/v0/meta/bases" | head -c 500 || echo "Set AIRTABLE_TOKEN"', [
         ("bases", "read", "List accessible Airtable bases", 'curl -fsSL -H "Authorization: Bearer $AIRTABLE_TOKEN" "https://api.airtable.com/v0/meta/bases"'),
         ("records", "read", "List records for <baseId>/<tableName> in target", 'curl -fsSL -H "Authorization: Bearer $AIRTABLE_TOKEN" "https://api.airtable.com/v0/$TAPY_TARGET?maxRecords=20"'),
     ]),
    ("coda", "coda://", "issues", "Coda REST API driver for docs, tables & rows", ["curl", "$CODA_TOKEN"],
     'test -n "$CODA_TOKEN" && curl -fsSL -H "Authorization: Bearer $CODA_TOKEN" "https://coda.io/apis/v1/whoami" || echo "Set CODA_TOKEN"', [
         ("docs", "read", "List Coda docs", 'curl -fsSL -H "Authorization: Bearer $CODA_TOKEN" "https://coda.io/apis/v1/docs?limit=15"'),
         ("tables", "read", "List tables in doc ID target", 'curl -fsSL -H "Authorization: Bearer $CODA_TOKEN" "https://coda.io/apis/v1/docs/$TAPY_TARGET/tables"'),
     ]),
    ("youtrack", "youtrack://", "issues", "JetBrains YouTrack REST API driver for issues & search", ["curl", "$YOUTRACK_URL", "$YOUTRACK_TOKEN"],
     'test -n "$YOUTRACK_URL" && curl -fsSL -H "Authorization: Bearer $YOUTRACK_TOKEN" "$YOUTRACK_URL/api/users/me?fields=login,name" || echo "Set YOUTRACK_URL and YOUTRACK_TOKEN"', [
         ("issues", "read", "Search YouTrack issues by query in payload", 'curl -fsSL -G -H "Authorization: Bearer $YOUTRACK_TOKEN" "$YOUTRACK_URL/api/issues" --data-urlencode "fields=idReadable,summary" --data-urlencode "query=${TAPY_PAYLOAD:-#Unresolved}" --data-urlencode "$top=15"'),
     ]),
    ("plane", "plane://", "issues", "Plane open-source issue tracker REST API driver", ["curl", "$PLANE_URL", "$PLANE_API_KEY"],
     'test -n "$PLANE_API_KEY" && echo "Plane API configured at ${PLANE_URL:-https://api.plane.so}" || echo "Set PLANE_API_KEY"', [
         ("projects", "read", "List projects in workspace slug target", 'curl -fsSL -H "X-API-Key: $PLANE_API_KEY" "${PLANE_URL:-https://api.plane.so}/api/v1/workspaces/$TAPY_TARGET/projects/"'),
     ]),
    ("basecamp", "basecamp://", "issues", "Basecamp 4 REST API driver for projects & to-dos", ["curl", "$BASECAMP_TOKEN", "$BASECAMP_ACCOUNT"],
     'test -n "$BASECAMP_TOKEN" && curl -fsSL -H "Authorization: Bearer $BASECAMP_TOKEN" "https://3.basecampapi.com/$BASECAMP_ACCOUNT/projects.json" | head -c 500 || echo "Set BASECAMP_TOKEN and BASECAMP_ACCOUNT"', [
         ("projects", "read", "List active Basecamp projects", 'curl -fsSL -H "Authorization: Bearer $BASECAMP_TOKEN" "https://3.basecampapi.com/$BASECAMP_ACCOUNT/projects.json"'),
     ]),

    # ── 7. Messaging, Email & Support (14) ───────────────────────────────────
    ("slack", "slack://", "comms", "Slack Web API driver for channels, history & posting", ["curl", "$SLACK_BOT_TOKEN"],
     'test -n "$SLACK_BOT_TOKEN" && curl -fsSL -H "Authorization: Bearer $SLACK_BOT_TOKEN" https://slack.com/api/auth.test || echo "Set SLACK_BOT_TOKEN"', [
         ("channels", "read", "List Slack channels visible to bot", 'curl -fsSL -H "Authorization: Bearer $SLACK_BOT_TOKEN" "https://slack.com/api/conversations.list?limit=25"'),
         ("history", "read", "Read recent messages from channel ID target", 'curl -fsSL -H "Authorization: Bearer $SLACK_BOT_TOKEN" "https://slack.com/api/conversations.history?channel=$TAPY_TARGET&limit=${TAPY_PAYLOAD:-10}"'),
         ("post", "mutate", "Send payload text to channel ID target", 'curl -fsSL -X POST -H "Authorization: Bearer $SLACK_BOT_TOKEN" -H "Content-Type: application/json" https://slack.com/api/chat.postMessage --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"channel\\":os.environ[\\"TAPY_TARGET\\"],\\"text\\":os.environ[\\"TAPY_PAYLOAD\\"]}))")"'),
     ]),
    ("discord", "discord://", "comms", "Discord REST/Webhook API driver for channel messages & posts", ["curl", "$DISCORD_BOT_TOKEN"],
     'test -n "$DISCORD_BOT_TOKEN" && curl -fsSL -H "Authorization: Bot $DISCORD_BOT_TOKEN" "https://discord.com/api/v10/users/@me" || echo "Set DISCORD_BOT_TOKEN"', [
         ("messages", "read", "Read recent messages in channel ID target", 'curl -fsSL -H "Authorization: Bot $DISCORD_BOT_TOKEN" "https://discord.com/api/v10/channels/$TAPY_TARGET/messages?limit=${TAPY_PAYLOAD:-10}"'),
         ("post", "mutate", "Post payload message to channel ID target", 'curl -fsSL -X POST -H "Authorization: Bot $DISCORD_BOT_TOKEN" -H "Content-Type: application/json" "https://discord.com/api/v10/channels/$TAPY_TARGET/messages" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"content\\":os.environ[\\"TAPY_PAYLOAD\\"]}))")"'),
     ]),
    ("telegram", "telegram://", "comms", "Telegram Bot API driver for updates & chat messages", ["curl", "$TELEGRAM_BOT_TOKEN"],
     'test -n "$TELEGRAM_BOT_TOKEN" && curl -fsSL "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/getMe" || echo "Set TELEGRAM_BOT_TOKEN"', [
         ("updates", "read", "Fetch recent bot updates", 'curl -fsSL "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/getUpdates?limit=10"'),
         ("send", "mutate", "Send payload text to chat_id in target", 'curl -fsSL -X POST "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/sendMessage" -d "chat_id=$TAPY_TARGET" --data-urlencode "text=$TAPY_PAYLOAD"'),
     ]),
    ("twilio", "twilio://", "comms", "Twilio CLI driver for SMS, phone numbers & message logs", ["twilio"],
     "twilio profiles:list", [
         ("messages", "read", "List recent Twilio SMS messages", "twilio api:core:messages:list --limit 15"),
         ("numbers", "read", "List incoming Twilio phone numbers", "twilio api:core:incoming-phone-numbers:list"),
         ("send_sms", "mutate", "Send SMS payload to E.164 phone number in target", 'twilio api:core:messages:create --from "$TWILIO_FROM" --to "$TAPY_TARGET" --body "$TAPY_PAYLOAD"'),
     ]),
    ("resend", "resend://", "comms", "Resend transactional email REST API driver", ["curl", "$RESEND_API_KEY"],
     'test -n "$RESEND_API_KEY" && curl -fsSL -H "Authorization: Bearer $RESEND_API_KEY" "https://api.resend.com/domains" || echo "Set RESEND_API_KEY"', [
         ("domains", "read", "List verified Resend sending domains", 'curl -fsSL -H "Authorization: Bearer $RESEND_API_KEY" "https://api.resend.com/domains"'),
         ("email", "read", "Inspect sent email ID in target", 'curl -fsSL -H "Authorization: Bearer $RESEND_API_KEY" "https://api.resend.com/emails/$TAPY_TARGET"'),
         ("send", "mutate", "Send JSON email payload via Resend", 'curl -fsSL -X POST -H "Authorization: Bearer $RESEND_API_KEY" -H "Content-Type: application/json" -d "$TAPY_PAYLOAD" "https://api.resend.com/emails"'),
     ]),
    ("sendgrid", "sendgrid://", "comms", "Twilio SendGrid REST API driver for stats & mail send", ["curl", "$SENDGRID_API_KEY"],
     'test -n "$SENDGRID_API_KEY" && curl -fsSL -H "Authorization: Bearer $SENDGRID_API_KEY" "https://api.sendgrid.com/v3/user/profile" || echo "Set SENDGRID_API_KEY"', [
         ("stats", "read", "Fetch SendGrid global stats (payload: start_date YYYY-MM-DD)", 'curl -fsSL -H "Authorization: Bearer $SENDGRID_API_KEY" "https://api.sendgrid.com/v3/stats?start_date=${TAPY_PAYLOAD:-2026-01-01}"'),
         ("send", "mutate", "Send SendGrid v3 JSON payload", 'curl -fsSL -X POST -H "Authorization: Bearer $SENDGRID_API_KEY" -H "Content-Type: application/json" -d "$TAPY_PAYLOAD" "https://api.sendgrid.com/v3/mail/send"'),
     ]),
    ("postmark", "postmark://", "comms", "Postmark transactional email REST API driver", ["curl", "$POSTMARK_SERVER_TOKEN"],
     'test -n "$POSTMARK_SERVER_TOKEN" && curl -fsSL -H "X-Postmark-Server-Token: $POSTMARK_SERVER_TOKEN" "https://api.postmarkapp.com/server" || echo "Set POSTMARK_SERVER_TOKEN"', [
         ("stats", "read", "Read Postmark outbound delivery stats", 'curl -fsSL -H "X-Postmark-Server-Token: $POSTMARK_SERVER_TOKEN" "https://api.postmarkapp.com/stats/outbound"'),
         ("bounces", "read", "List recent email bounces", 'curl -fsSL -H "X-Postmark-Server-Token: $POSTMARK_SERVER_TOKEN" "https://api.postmarkapp.com/bounces?count=10&offset=0"'),
     ]),
    ("mailgun", "mailgun://", "comms", "Mailgun REST API driver for domains, events & email logs", ["curl", "$MAILGUN_API_KEY"],
     'test -n "$MAILGUN_API_KEY" && curl -fsSL -u "api:$MAILGUN_API_KEY" "https://api.mailgun.net/v3/domains" || echo "Set MAILGUN_API_KEY"', [
         ("domains", "read", "List Mailgun domains", 'curl -fsSL -u "api:$MAILGUN_API_KEY" "https://api.mailgun.net/v3/domains"'),
         ("events", "read", "Read recent email events for domain in target", 'curl -fsSL -u "api:$MAILGUN_API_KEY" "https://api.mailgun.net/v3/$TAPY_TARGET/events?limit=15"'),
     ]),
    ("intercom", "intercom://", "comms", "Intercom REST API driver for contacts & open conversations", ["curl", "$INTERCOM_TOKEN"],
     'test -n "$INTERCOM_TOKEN" && curl -fsSL -H "Authorization: Bearer $INTERCOM_TOKEN" -H "Intercom-Version: 2.11" "https://api.intercom.io/me" | head -c 400 || echo "Set INTERCOM_TOKEN"', [
         ("conversations", "read", "List recent Intercom conversations", 'curl -fsSL -H "Authorization: Bearer $INTERCOM_TOKEN" -H "Intercom-Version: 2.11" "https://api.intercom.io/conversations?per_page=10"'),
         ("contacts", "read", "List recent Intercom contacts", 'curl -fsSL -H "Authorization: Bearer $INTERCOM_TOKEN" -H "Intercom-Version: 2.11" "https://api.intercom.io/contacts?per_page=10"'),
     ]),
    ("zendesk", "zendesk://", "comms", "Zendesk Support REST API driver for tickets & replies", ["curl", "$ZENDESK_URL", "$ZENDESK_AUTH"],
     'test -n "$ZENDESK_URL" && curl -fsSL -u "$ZENDESK_AUTH" "$ZENDESK_URL/api/v2/users/me.json" | head -c 400 || echo "Set ZENDESK_URL and ZENDESK_AUTH"', [
         ("tickets", "read", "List recent Zendesk tickets", 'curl -fsSL -u "$ZENDESK_AUTH" "$ZENDESK_URL/api/v2/tickets.json?per_page=15"'),
         ("get", "read", "Inspect ticket ID in target", 'curl -fsSL -u "$ZENDESK_AUTH" "$ZENDESK_URL/api/v2/tickets/$TAPY_TARGET.json"'),
     ]),
    ("freshdesk", "freshdesk://", "comms", "Freshdesk Support REST API driver for tickets & updates", ["curl", "$FRESHDESK_URL", "$FRESHDESK_API_KEY"],
     'test -n "$FRESHDESK_URL" && curl -fsSL -u "$FRESHDESK_API_KEY:X" "$FRESHDESK_URL/api/v2/agents/me" | head -c 400 || echo "Set FRESHDESK_URL and FRESHDESK_API_KEY"', [
         ("tickets", "read", "List recent Freshdesk tickets", 'curl -fsSL -u "$FRESHDESK_API_KEY:X" "$FRESHDESK_URL/api/v2/tickets?per_page=15"'),
     ]),
    ("hubspot", "hubspot://", "comms", "HubSpot CRM REST API driver for contacts, companies & deals", ["curl", "$HUBSPOT_TOKEN"],
     'test -n "$HUBSPOT_TOKEN" && curl -fsSL -H "Authorization: Bearer $HUBSPOT_TOKEN" "https://api.hubapi.com/crm/v3/objects/contacts?limit=5" | head -c 500 || echo "Set HUBSPOT_TOKEN"', [
         ("contacts", "read", "List HubSpot CRM contacts", 'curl -fsSL -H "Authorization: Bearer $HUBSPOT_TOKEN" "https://api.hubapi.com/crm/v3/objects/contacts?limit=15"'),
         ("deals", "read", "List HubSpot CRM deals", 'curl -fsSL -H "Authorization: Bearer $HUBSPOT_TOKEN" "https://api.hubapi.com/crm/v3/objects/deals?limit=15"'),
     ]),
    ("salesforce", "sf://", "comms", "Salesforce CLI (sf) driver for orgs, SOQL queries & deploys", ["sf"],
     "sf org list", [
         ("orgs", "read", "List authenticated Salesforce orgs", "sf org list"),
         ("query", "read", "Run SOQL query in payload", 'sf data query --query "$TAPY_PAYLOAD"'),
         ("deploy", "mutate", "Deploy metadata to target org", 'sf project deploy start --target-org "$TAPY_TARGET"'),
     ]),
    ("pipedrive", "pipedrive://", "comms", "Pipedrive CRM REST API driver for deals & organizations", ["curl", "$PIPEDRIVE_API_TOKEN"],
     'test -n "$PIPEDRIVE_API_TOKEN" && curl -fsSL "https://api.pipedrive.com/v1/users/me?api_token=$PIPEDRIVE_API_TOKEN" | head -c 400 || echo "Set PIPEDRIVE_API_TOKEN"', [
         ("deals", "read", "List open Pipedrive deals", 'curl -fsSL "https://api.pipedrive.com/v1/deals?status=open&limit=15&api_token=$PIPEDRIVE_API_TOKEN"'),
     ]),

    # ── 8. Payments, Commerce & Billing (10) ─────────────────────────────────
    ("stripe", "stripe://", "payments", "Stripe CLI driver for customers, charges, webhooks & refunds", ["stripe"],
     "stripe --version && stripe config --list | head -n 15", [
         ("customers", "read", "List recent Stripe customers", 'stripe customers list --limit "${TAPY_PAYLOAD:-10}"'),
         ("charges", "read", "List recent Stripe charges", 'stripe charges list --limit "${TAPY_PAYLOAD:-10}"'),
         ("events", "read", "List recent Stripe events", 'stripe events list --limit "${TAPY_PAYLOAD:-10}"'),
         ("trigger", "mutate", "Trigger a test webhook event", 'stripe trigger "${TAPY_PAYLOAD:-payment_intent.succeeded}"'),
         ("refund", "destructive", "Create refund for charge ID in target/payload", 'stripe refunds create --charge "${TAPY_PAYLOAD:-$TAPY_TARGET}"'),
     ]),
    ("shopify", "shopify://", "payments", "Shopify CLI driver for stores, themes & app info", ["shopify"],
     "shopify version", [
         ("app_info", "read", "Show current Shopify app info", "shopify app info"),
         ("themes", "read", "List themes on store in target", 'shopify theme list --store "$TAPY_TARGET"'),
         ("theme_push", "mutate", "Push theme to store in target", 'shopify theme push --store "$TAPY_TARGET"'),
     ]),
    ("paypal", "paypal://", "payments", "PayPal REST API driver for orders & balances", ["curl", "$PAYPAL_ACCESS_TOKEN"],
     'test -n "$PAYPAL_ACCESS_TOKEN" && echo "PayPal token configured" || echo "Set PAYPAL_ACCESS_TOKEN"', [
         ("order", "read", "Inspect PayPal order ID in target", 'curl -fsSL -H "Authorization: Bearer $PAYPAL_ACCESS_TOKEN" "https://api-m.paypal.com/v2/checkout/orders/$TAPY_TARGET"'),
         ("capture", "mutate", "Capture authorized PayPal order ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $PAYPAL_ACCESS_TOKEN" -H "Content-Type: application/json" "https://api-m.paypal.com/v2/checkout/orders/$TAPY_TARGET/capture"'),
     ]),
    ("paddle", "paddle://", "payments", "Paddle Billing REST API driver for products, subscriptions & transactions", ["curl", "$PADDLE_API_KEY"],
     'test -n "$PADDLE_API_KEY" && curl -fsSL -H "Authorization: Bearer $PADDLE_API_KEY" "https://api.paddle.com/products?per_page=10" | head -c 500 || echo "Set PADDLE_API_KEY"', [
         ("products", "read", "List Paddle products", 'curl -fsSL -H "Authorization: Bearer $PADDLE_API_KEY" "https://api.paddle.com/products?per_page=15"'),
         ("subscriptions", "read", "List active Paddle subscriptions", 'curl -fsSL -H "Authorization: Bearer $PADDLE_API_KEY" "https://api.paddle.com/subscriptions?per_page=15"'),
         ("cancel", "destructive", "Cancel subscription ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $PADDLE_API_KEY" -H "Content-Type: application/json" -d "{\\"effective_from\\":\\"next_billing_period\\"}" "https://api.paddle.com/subscriptions/$TAPY_TARGET/cancel"'),
     ]),
    ("lemonsqueezy", "lemon://", "payments", "Lemon Squeezy REST API driver for stores, orders & licenses", ["curl", "$LEMONSQUEEZY_API_KEY"],
     'test -n "$LEMONSQUEEZY_API_KEY" && curl -fsSL -H "Authorization: Bearer $LEMONSQUEEZY_API_KEY" -H "Accept: application/vnd.api+json" "https://api.lemonsqueezy.com/v1/stores" | head -c 500 || echo "Set LEMONSQUEEZY_API_KEY"', [
         ("stores", "read", "List Lemon Squeezy stores", 'curl -fsSL -H "Authorization: Bearer $LEMONSQUEEZY_API_KEY" -H "Accept: application/vnd.api+json" "https://api.lemonsqueezy.com/v1/stores"'),
         ("orders", "read", "List recent Lemon Squeezy orders", 'curl -fsSL -H "Authorization: Bearer $LEMONSQUEEZY_API_KEY" -H "Accept: application/vnd.api+json" "https://api.lemonsqueezy.com/v1/orders?page[size]=15"'),
     ]),
    ("square", "square://", "payments", "Square REST API driver for locations, catalog & payments", ["curl", "$SQUARE_ACCESS_TOKEN"],
     'test -n "$SQUARE_ACCESS_TOKEN" && curl -fsSL -H "Authorization: Bearer $SQUARE_ACCESS_TOKEN" "https://connect.squareup.com/v2/locations" | head -c 500 || echo "Set SQUARE_ACCESS_TOKEN"', [
         ("locations", "read", "List Square merchant locations", 'curl -fsSL -H "Authorization: Bearer $SQUARE_ACCESS_TOKEN" "https://connect.squareup.com/v2/locations"'),
         ("payments", "read", "List recent Square payments", 'curl -fsSL -H "Authorization: Bearer $SQUARE_ACCESS_TOKEN" "https://connect.squareup.com/v2/payments?limit=15"'),
     ]),
    ("mercury", "mercury://", "payments", "Mercury Banking REST API driver for account balances & transactions", ["curl", "$MERCURY_API_TOKEN"],
     'test -n "$MERCURY_API_TOKEN" && curl -fsSL -H "Authorization: Bearer $MERCURY_API_TOKEN" "https://api.mercury.com/api/v1/accounts" | head -c 600 || echo "Set MERCURY_API_TOKEN"', [
         ("accounts", "read", "List Mercury bank accounts & balances", 'curl -fsSL -H "Authorization: Bearer $MERCURY_API_TOKEN" "https://api.mercury.com/api/v1/accounts"'),
         ("transactions", "read", "List recent transactions for account ID target", 'curl -fsSL -H "Authorization: Bearer $MERCURY_API_TOKEN" "https://api.mercury.com/api/v1/account/$TAPY_TARGET/transactions?limit=15"'),
     ]),
    ("wise", "wise://", "payments", "Wise Business REST API driver for profiles & balances", ["curl", "$WISE_API_TOKEN"],
     'test -n "$WISE_API_TOKEN" && curl -fsSL -H "Authorization: Bearer $WISE_API_TOKEN" "https://api.transferwise.com/v2/profiles" | head -c 500 || echo "Set WISE_API_TOKEN"', [
         ("profiles", "read", "List Wise profiles", 'curl -fsSL -H "Authorization: Bearer $WISE_API_TOKEN" "https://api.transferwise.com/v2/profiles"'),
         ("balances", "read", "List currency balances for profile ID target", 'curl -fsSL -H "Authorization: Bearer $WISE_API_TOKEN" "https://api.transferwise.com/v4/profiles/$TAPY_TARGET/balances?types=STANDARD"'),
     ]),
    ("plaid", "plaid://", "payments", "Plaid Sandbox/API diagnostics driver for item & institution lookup", ["curl", "$PLAID_CLIENT_ID", "$PLAID_SECRET"],
     'test -n "$PLAID_CLIENT_ID" && echo "Plaid client configured" || echo "Set PLAID_CLIENT_ID and PLAID_SECRET"', [
         ("institutions", "read", "Search Plaid institutions by payload", 'curl -fsSL -X POST -H "Content-Type: application/json" -d "{\\"client_id\\":\\"$PLAID_CLIENT_ID\\",\\"secret\\":\\"$PLAID_SECRET\\",\\"query\\":\\"${TAPY_PAYLOAD:-Chase}\\",\\"products\\":[\\"transactions\\"],\\"country_codes\\":[\\"US\\"]}" "https://sandbox.plaid.com/institutions/search"'),
     ]),
    ("gumroad", "gumroad://", "payments", "Gumroad REST API driver for products & sales", ["curl", "$GUMROAD_ACCESS_TOKEN"],
     'test -n "$GUMROAD_ACCESS_TOKEN" && curl -fsSL "https://api.gumroad.com/v2/user?access_token=$GUMROAD_ACCESS_TOKEN" | head -c 400 || echo "Set GUMROAD_ACCESS_TOKEN"', [
         ("products", "read", "List Gumroad products", 'curl -fsSL "https://api.gumroad.com/v2/products?access_token=$GUMROAD_ACCESS_TOKEN"'),
         ("sales", "read", "List recent Gumroad sales", 'curl -fsSL "https://api.gumroad.com/v2/sales?access_token=$GUMROAD_ACCESS_TOKEN"'),
     ]),

    # ── 9. Observability, Logging & Incidents (14) ───────────────────────────
    ("sentry", "sentry://", "observability", "Sentry REST API driver for inspecting & resolving errors", ["curl", "$SENTRY_AUTH_TOKEN"],
     'test -n "$SENTRY_AUTH_TOKEN" && curl -fsSL -H "Authorization: Bearer $SENTRY_AUTH_TOKEN" "https://sentry.io/api/0/organizations/" | head -c 400 || echo "Set SENTRY_AUTH_TOKEN"', [
         ("issues", "read", "List unresolved issues for <org>/<project> in target", 'curl -fsSL -H "Authorization: Bearer $SENTRY_AUTH_TOKEN" "https://sentry.io/api/0/projects/$TAPY_TARGET/issues/?query=is:unresolved&limit=10"'),
         ("events", "read", "List recent error events for <org>/<project> in target", 'curl -fsSL -H "Authorization: Bearer $SENTRY_AUTH_TOKEN" "https://sentry.io/api/0/projects/$TAPY_TARGET/events/?limit=10"'),
         ("resolve", "mutate", "Mark Sentry issue ID as resolved", 'curl -fsSL -X PUT -H "Authorization: Bearer $SENTRY_AUTH_TOKEN" -H "Content-Type: application/json" -d "{\\"status\\":\\"resolved\\"}" "https://sentry.io/api/0/issues/${TAPY_PAYLOAD:-$TAPY_TARGET}/"'),
     ]),
    ("datadog", "datadog://", "observability", "Datadog REST API driver for monitors, alerts & incidents", ["curl", "$DD_API_KEY", "$DD_APP_KEY"],
     'test -n "$DD_API_KEY" && curl -fsSL -H "DD-API-KEY: $DD_API_KEY" "https://api.datadoghq.com/api/v1/validate" || echo "Set DD_API_KEY and DD_APP_KEY"', [
         ("monitors", "read", "List triggered/all Datadog monitors", 'curl -fsSL -H "DD-API-KEY: $DD_API_KEY" -H "DD-APPLICATION-KEY: $DD_APP_KEY" "https://api.datadoghq.com/api/v1/monitor?page_size=20"'),
         ("mute_monitor", "mutate", "Mute monitor ID in target", 'curl -fsSL -X POST -H "DD-API-KEY: $DD_API_KEY" -H "DD-APPLICATION-KEY: $DD_APP_KEY" "https://api.datadoghq.com/api/v1/monitor/$TAPY_TARGET/mute"'),
     ]),
    ("grafana", "grafana://", "observability", "Grafana REST API driver for dashboards, datasources & alerts", ["curl", "$GRAFANA_URL", "$GRAFANA_TOKEN"],
     'test -n "$GRAFANA_URL" && curl -fsSL -H "Authorization: Bearer $GRAFANA_TOKEN" "$GRAFANA_URL/api/health" || echo "Set GRAFANA_URL and GRAFANA_TOKEN"', [
         ("dashboards", "read", "Search Grafana dashboards", 'curl -fsSL -H "Authorization: Bearer $GRAFANA_TOKEN" "$GRAFANA_URL/api/search?type=dash-db&limit=20"'),
         ("datasources", "read", "List configured Grafana datasources", 'curl -fsSL -H "Authorization: Bearer $GRAFANA_TOKEN" "$GRAFANA_URL/api/datasources"'),
         ("alerts", "read", "List Grafana alerting rules", 'curl -fsSL -H "Authorization: Bearer $GRAFANA_TOKEN" "$GRAFANA_URL/api/v1/provisioning/alert-rules"'),
     ]),
    ("prometheus", "prom://", "observability", "Prometheus HTTP API driver for PromQL queries, targets & alerts", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9090}/-/ready"', [
         ("query", "read", "Evaluate instant PromQL expression in payload", 'curl -fsSL -G "http://${TAPY_TARGET:-127.0.0.1:9090}/api/v1/query" --data-urlencode "query=${TAPY_PAYLOAD:-up}"'),
         ("alerts", "read", "List active Prometheus alerts", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9090}/api/v1/alerts"'),
         ("targets", "read", "List scrape targets & health", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9090}/api/v1/targets?state=active"'),
     ]),
    ("loki", "loki://", "observability", "Grafana Loki (logcli) LogQL querying driver", ["logcli"],
     "logcli labels", [
         ("labels", "read", "List Loki log stream labels", "logcli labels"),
         ("query", "read", "Run LogQL query in payload", 'logcli query --limit=40 "$TAPY_PAYLOAD"'),
     ]),
    ("jaeger", "jaeger://", "observability", "Jaeger distributed tracing HTTP API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:16686}/api/services"', [
         ("services", "read", "List traced services in Jaeger", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:16686}/api/services"'),
         ("traces", "read", "Fetch recent traces for service name in payload", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:16686}/api/traces?service=$TAPY_PAYLOAD&limit=10"'),
     ]),
    ("newrelic", "newrelic://", "observability", "New Relic NerdGraph GraphQL API driver for NRQL queries", ["curl", "$NEW_RELIC_API_KEY"],
     'test -n "$NEW_RELIC_API_KEY" && curl -fsSL -X POST -H "API-Key: $NEW_RELIC_API_KEY" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ actor { user { name email } } }\\"}" "https://api.newrelic.com/graphql" || echo "Set NEW_RELIC_API_KEY"', [
         ("nrql", "read", "Run NRQL query in payload against account ID target", 'curl -fsSL -X POST -H "API-Key: $NEW_RELIC_API_KEY" -H "Content-Type: application/json" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"query\\":\\"query($a:Int!,$q:Nrql!){ actor { account(id:$a){ nrql(query:$q){ results } } } }\\",\\"variables\\":{\\"a\\":int(os.environ[\\"TAPY_TARGET\\"]),\\"q\\":os.environ[\\"TAPY_PAYLOAD\\"]}}))" )" "https://api.newrelic.com/graphql"'),
     ]),
    ("honeycomb", "honeycomb://", "observability", "Honeycomb REST API driver for datasets, boards & SLOs", ["curl", "$HONEYCOMB_API_KEY"],
     'test -n "$HONEYCOMB_API_KEY" && curl -fsSL -H "X-Honeycomb-Team: $HONEYCOMB_API_KEY" "https://api.honeycomb.io/1/auth" || echo "Set HONEYCOMB_API_KEY"', [
         ("datasets", "read", "List Honeycomb datasets", 'curl -fsSL -H "X-Honeycomb-Team: $HONEYCOMB_API_KEY" "https://api.honeycomb.io/1/datasets"'),
         ("slos", "read", "List SLOs for dataset slug in target", 'curl -fsSL -H "X-Honeycomb-Team: $HONEYCOMB_API_KEY" "https://api.honeycomb.io/1/slos/$TAPY_TARGET"'),
     ]),
    ("pagerduty", "pagerduty://", "observability", "PagerDuty REST API driver for on-call schedules & incidents", ["curl", "$PAGERDUTY_TOKEN"],
     'test -n "$PAGERDUTY_TOKEN" && curl -fsSL -H "Authorization: Token token=$PAGERDUTY_TOKEN" "https://api.pagerduty.com/incidents?statuses[]=triggered&statuses[]=acknowledged" | head -c 500 || echo "Set PAGERDUTY_TOKEN"', [
         ("incidents", "read", "List triggered & acknowledged incidents", 'curl -fsSL -H "Authorization: Token token=$PAGERDUTY_TOKEN" "https://api.pagerduty.com/incidents?statuses[]=triggered&statuses[]=acknowledged&limit=15"'),
         ("oncalls", "read", "Show who is currently on call", 'curl -fsSL -H "Authorization: Token token=$PAGERDUTY_TOKEN" "https://api.pagerduty.com/oncalls?limit=15"'),
         ("ack", "mutate", "Acknowledge incident ID in target", 'curl -fsSL -X PUT -H "Authorization: Token token=$PAGERDUTY_TOKEN" -H "Content-Type: application/json" -d "{\\"incident\\":{\\"type\\":\\"incident_reference\\",\\"status\\":\\"acknowledged\\"}}" "https://api.pagerduty.com/incidents/$TAPY_TARGET"'),
     ]),
    ("opsgenie", "opsgenie://", "observability", "Opsgenie REST API driver for open alerts & acknowledgements", ["curl", "$OPSGENIE_API_KEY"],
     'test -n "$OPSGENIE_API_KEY" && curl -fsSL -H "Authorization: GenieKey $OPSGENIE_API_KEY" "https://api.opsgenie.com/v2/alerts?limit=10" | head -c 500 || echo "Set OPSGENIE_API_KEY"', [
         ("alerts", "read", "List open Opsgenie alerts", 'curl -fsSL -H "Authorization: GenieKey $OPSGENIE_API_KEY" "https://api.opsgenie.com/v2/alerts?query=status:open&limit=15"'),
         ("ack", "mutate", "Acknowledge alert ID in target", 'curl -fsSL -X POST -H "Authorization: GenieKey $OPSGENIE_API_KEY" -H "Content-Type: application/json" -d "{}" "https://api.opsgenie.com/v2/alerts/$TAPY_TARGET/acknowledge"'),
     ]),
    ("betterstack", "betterstack://", "observability", "Better Stack Uptime REST API driver for monitors & incidents", ["curl", "$BETTERSTACK_TOKEN"],
     'test -n "$BETTERSTACK_TOKEN" && curl -fsSL -H "Authorization: Bearer $BETTERSTACK_TOKEN" "https://uptime.betterstack.com/api/v2/monitors" | head -c 500 || echo "Set BETTERSTACK_TOKEN"', [
         ("monitors", "read", "List uptime monitors", 'curl -fsSL -H "Authorization: Bearer $BETTERSTACK_TOKEN" "https://uptime.betterstack.com/api/v2/monitors"'),
         ("incidents", "read", "List recent uptime incidents", 'curl -fsSL -H "Authorization: Bearer $BETTERSTACK_TOKEN" "https://uptime.betterstack.com/api/v2/incidents"'),
     ]),
    ("posthog", "posthog://", "observability", "PostHog REST API driver for feature flags, insights & events", ["curl", "$POSTHOG_API_KEY"],
     'test -n "$POSTHOG_API_KEY" && curl -fsSL -H "Authorization: Bearer $POSTHOG_API_KEY" "https://app.posthog.com/api/projects/" | head -c 500 || echo "Set POSTHOG_API_KEY"', [
         ("flags", "read", "List feature flags for project ID target", 'curl -fsSL -H "Authorization: Bearer $POSTHOG_API_KEY" "https://app.posthog.com/api/projects/$TAPY_TARGET/feature_flags/"'),
         ("insights", "read", "List insights for project ID target", 'curl -fsSL -H "Authorization: Bearer $POSTHOG_API_KEY" "https://app.posthog.com/api/projects/$TAPY_TARGET/insights/?limit=10"'),
     ]),
    ("mixpanel", "mixpanel://", "observability", "Mixpanel Query API driver for top events & segmentation", ["curl", "$MIXPANEL_AUTH"],
     'test -n "$MIXPANEL_AUTH" && curl -fsSL -u "$MIXPANEL_AUTH" "https://mixpanel.com/api/query/events/names?type=general&limit=15" || echo "Set MIXPANEL_AUTH (service_user:secret)"', [
         ("events", "read", "List top tracked Mixpanel event names", 'curl -fsSL -u "$MIXPANEL_AUTH" "https://mixpanel.com/api/query/events/names?type=general&limit=20"'),
     ]),
    ("amplitude", "amplitude://", "observability", "Amplitude Dashboard REST API driver for active user metrics", ["curl", "$AMPLITUDE_AUTH"],
     'test -n "$AMPLITUDE_AUTH" && echo "Amplitude API configured" || echo "Set AMPLITUDE_AUTH (api_key:secret_key)"', [
         ("active", "read", "Fetch active user counts (payload: start=YYYYMMDD&end=YYYYMMDD)", 'curl -fsSL -u "$AMPLITUDE_AUTH" "https://amplitude.com/api/2/users?${TAPY_PAYLOAD:-start=20261201&end=20261207}"'),
     ]),

    # ── 10. Security, Secrets & Auth (14) ────────────────────────────────────
    ("1password", "op://", "security", "1Password CLI (op) driver for vaults & item metadata (redacted)", ["op"],
     "op --version && op vault list", [
         ("vaults", "read", "List 1Password vaults", "op vault list"),
         ("items", "read", "List item titles in vault target", 'op item list --vault "$TAPY_TARGET"'),
         ("whoami", "read", "Show signed-in 1Password account", "op whoami"),
     ]),
    ("bitwarden", "bw://", "security", "Bitwarden CLI (bw) driver for vault status & sync", ["bw"],
     "bw status", [
         ("status", "read", "Show Bitwarden vault lock status", "bw status"),
         ("folders", "read", "List Bitwarden folders", "bw list folders"),
         ("sync", "mutate", "Sync Bitwarden vault", "bw sync"),
         ("lock", "mutate", "Lock Bitwarden vault immediately", "bw lock"),
     ]),
    ("doppler", "doppler://", "security", "Doppler secrets manager CLI driver (key names & configs)", ["doppler"],
     "doppler me && doppler projects", [
         ("projects", "read", "List Doppler projects", "doppler projects"),
         ("configs", "read", "List configs for project in target", 'doppler configs --project "$TAPY_TARGET"'),
         ("keys", "read", "List secret key names (no values) for project target", 'doppler secrets --only-names --project "$TAPY_TARGET"'),
     ]),
    ("infisical", "infisical://", "security", "Infisical open-source secrets manager CLI driver", ["infisical"],
     "infisical --version", [
         ("keys", "read", "List secret names (no values) for env in target", 'infisical secrets --env="${TAPY_TARGET:-dev}" --plain | cut -d= -f1'),
         ("scan", "read", "Scan git repo for leaked secrets", "infisical scan"),
     ]),
    ("sops", "sops://", "security", "Mozilla SOPS encrypted YAML/JSON secrets driver", ["sops"],
     "sops --version", [
         ("keys", "read", "Show top-level keys of encrypted file in target", 'sops -d "$TAPY_TARGET" | head -n 30 | sed "s/:.*/: <redacted>/"'),
         ("rotate", "mutate", "Rotate data key for SOPS file in target", 'sops -r -i "$TAPY_TARGET"'),
     ]),
    ("trivy", "trivy://", "security", "Aqua Trivy vulnerability scanner for images, filesystems & IaC", ["trivy"],
     "trivy --version", [
         ("fs", "read", "Scan local filesystem path in target for CVEs", 'trivy fs --severity HIGH,CRITICAL "${TAPY_TARGET:-.}"'),
         ("image", "read", "Scan container image in target for CVEs", 'trivy image --severity HIGH,CRITICAL "$TAPY_TARGET"'),
         ("config", "read", "Scan Terraform/K8s/Docker misconfigs in target", 'trivy config "${TAPY_TARGET:-.}"'),
     ]),
    ("grype", "grype://", "security", "Anchore Grype container & directory CVE scanner driver", ["grype"],
     "grype version", [
         ("scan", "read", "Scan image or dir in target for vulnerabilities", 'grype "${TAPY_TARGET:-dir:.}"'),
     ]),
    ("syft", "syft://", "security", "Anchore Syft SBOM generator CLI driver", ["syft"],
     "syft version", [
         ("sbom", "read", "Generate SPDX/table SBOM for target", 'syft "${TAPY_TARGET:-dir:.}"'),
     ]),
    ("semgrep", "semgrep://", "security", "Semgrep static security & code pattern scanner driver", ["semgrep"],
     "semgrep --version", [
         ("scan", "read", "Run Semgrep auto rules on target path", 'semgrep --config auto --quiet "${TAPY_TARGET:-.}"'),
     ]),
    ("gitleaks", "gitleaks://", "security", "Gitleaks secret & credential leak scanner for Git repos", ["gitleaks"],
     "gitleaks version", [
         ("detect", "read", "Scan Git repo in target for leaked secrets", 'gitleaks detect --source "${TAPY_TARGET:-.}" --no-banner'),
         ("protect", "read", "Scan staged git changes before commit", 'gitleaks protect --staged --source "${TAPY_TARGET:-.}" --no-banner'),
     ]),
    ("nmap", "nmap://", "security", "Nmap network port & service discovery driver", ["nmap"],
     "nmap --version | head -n 2", [
         ("fast", "read", "Fast top-100 TCP port scan of host in target", 'nmap -F "$TAPY_TARGET"'),
         ("ping", "read", "Host discovery ping sweep of CIDR in target", 'nmap -sn "$TAPY_TARGET"'),
     ]),
    ("nuclei", "nuclei://", "security", "ProjectDiscovery Nuclei template vulnerability scanner driver", ["nuclei"],
     "nuclei -version", [
         ("scan", "read", "Run Nuclei severity high/critical scan against URL target", 'nuclei -u "$TAPY_TARGET" -severity high,critical -silent'),
     ]),
    ("auth0", "auth0://", "security", "Auth0 CLI driver for tenants, apps, APIs & live auth logs", ["auth0"],
     "auth0 tenants list", [
         ("apps", "read", "List Auth0 applications", "auth0 apps list"),
         ("apis", "read", "List Auth0 APIs", "auth0 apis list"),
         ("logs", "read", "Show recent Auth0 tenant logs", "auth0 logs list --number 20"),
     ]),
    ("clerk", "clerk://", "security", "Clerk Auth REST API driver for users, orgs & sessions", ["curl", "$CLERK_SECRET_KEY"],
     'test -n "$CLERK_SECRET_KEY" && curl -fsSL -H "Authorization: Bearer $CLERK_SECRET_KEY" "https://api.clerk.com/v1/users/count" || echo "Set CLERK_SECRET_KEY"', [
         ("count", "read", "Count registered Clerk users", 'curl -fsSL -H "Authorization: Bearer $CLERK_SECRET_KEY" "https://api.clerk.com/v1/users/count"'),
         ("users", "read", "List recent Clerk users", 'curl -fsSL -H "Authorization: Bearer $CLERK_SECRET_KEY" "https://api.clerk.com/v1/users?limit=10"'),
         ("revoke_session", "destructive", "Revoke Clerk session ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $CLERK_SECRET_KEY" "https://api.clerk.com/v1/sessions/$TAPY_TARGET/revoke"'),
     ]),

    # ── 11. AI, LLMs & ML Ops (14) ───────────────────────────────────────────
    ("ollama", "ollama://", "ai", "Ollama local LLM manager driver for models, ps & pulls", ["ollama"],
     "ollama list && ollama ps", [
         ("list", "read", "List downloaded local Ollama models", "ollama list"),
         ("ps", "read", "List currently loaded models in VRAM/RAM", "ollama ps"),
         ("pull", "mutate", "Download model tag in target", 'ollama pull "$TAPY_TARGET"'),
         ("rm", "destructive", "Remove local Ollama model in target", 'ollama rm "$TAPY_TARGET"'),
     ]),
    ("openai", "openai://", "ai", "OpenAI REST API driver for models, batches & fine-tunes", ["curl", "$OPENAI_API_KEY"],
     'test -n "$OPENAI_API_KEY" && curl -fsSL -H "Authorization: Bearer $OPENAI_API_KEY" "https://api.openai.com/v1/models" | head -c 500 || echo "Set OPENAI_API_KEY"', [
         ("models", "read", "List available OpenAI models", 'curl -fsSL -H "Authorization: Bearer $OPENAI_API_KEY" "https://api.openai.com/v1/models" | python3 -c "import sys,json; print(\"\\n\".join(m[\"id\"] for m in json.load(sys.stdin)[\"data\"][:30]))"'),
         ("batches", "read", "List recent OpenAI Batch API jobs", 'curl -fsSL -H "Authorization: Bearer $OPENAI_API_KEY" "https://api.openai.com/v1/batches?limit=10"'),
     ]),
    ("anthropic", "anthropic://", "ai", "Anthropic Messages & Models REST API driver", ["curl", "$ANTHROPIC_API_KEY"],
     'test -n "$ANTHROPIC_API_KEY" && curl -fsSL -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" "https://api.anthropic.com/v1/models" | head -c 500 || echo "Set ANTHROPIC_API_KEY"', [
         ("models", "read", "List available Claude models", 'curl -fsSL -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" "https://api.anthropic.com/v1/models"'),
         ("batches", "read", "List Anthropic message batches", 'curl -fsSL -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" "https://api.anthropic.com/v1/messages/batches?limit=10"'),
     ]),
    ("gemini", "gemini://", "ai", "Google Gemini API driver for models & tuned models", ["curl", "$GEMINI_API_KEY"],
     'test -n "$GEMINI_API_KEY" && curl -fsSL "https://generativelanguage.googleapis.com/v1beta/models?key=$GEMINI_API_KEY" | head -c 500 || echo "Set GEMINI_API_KEY"', [
         ("models", "read", "List available Gemini models", 'curl -fsSL "https://generativelanguage.googleapis.com/v1beta/models?key=$GEMINI_API_KEY" | python3 -c "import sys,json; print(\"\\n\".join(m[\"name\"] for m in json.load(sys.stdin).get(\"models\",[])[:30]))"'),
     ]),
    ("huggingface", "hf://", "ai", "Hugging Face CLI (huggingface-cli) driver for repos, cache & downloads", ["huggingface-cli"],
     "huggingface-cli whoami 2>/dev/null || huggingface-cli env", [
         ("cache", "read", "Scan local Hugging Face model cache size", "huggingface-cli scan-cache"),
         ("download", "mutate", "Download HF repo ID in target", 'huggingface-cli download "$TAPY_TARGET"'),
     ]),
    ("replicate", "replicate://", "ai", "Replicate REST API driver for model predictions & deployments", ["curl", "$REPLICATE_API_TOKEN"],
     'test -n "$REPLICATE_API_TOKEN" && curl -fsSL -H "Authorization: Bearer $REPLICATE_API_TOKEN" "https://api.replicate.com/v1/account" || echo "Set REPLICATE_API_TOKEN"', [
         ("predictions", "read", "List recent Replicate predictions", 'curl -fsSL -H "Authorization: Bearer $REPLICATE_API_TOKEN" "https://api.replicate.com/v1/predictions" | head -c 1500'),
         ("cancel", "destructive", "Cancel prediction ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $REPLICATE_API_TOKEN" "https://api.replicate.com/v1/predictions/$TAPY_TARGET/cancel"'),
     ]),
    ("groq", "groq://", "ai", "Groq Cloud REST API driver for ultra-fast LPU models", ["curl", "$GROQ_API_KEY"],
     'test -n "$GROQ_API_KEY" && curl -fsSL -H "Authorization: Bearer $GROQ_API_KEY" "https://api.groq.com/openai/v1/models" | head -c 500 || echo "Set GROQ_API_KEY"', [
         ("models", "read", "List available Groq LPU models", 'curl -fsSL -H "Authorization: Bearer $GROQ_API_KEY" "https://api.groq.com/openai/v1/models"'),
     ]),
    ("openrouter", "openrouter://", "ai", "OpenRouter REST API driver for credits, keys & model routing", ["curl", "$OPENROUTER_API_KEY"],
     'test -n "$OPENROUTER_API_KEY" && curl -fsSL -H "Authorization: Bearer $OPENROUTER_API_KEY" "https://openrouter.ai/api/v1/auth/key" || echo "Set OPENROUTER_API_KEY"', [
         ("credits", "read", "Check OpenRouter credit balance & usage", 'curl -fsSL -H "Authorization: Bearer $OPENROUTER_API_KEY" "https://openrouter.ai/api/v1/credits"'),
         ("models", "read", "List top OpenRouter models", 'curl -fsSL "https://openrouter.ai/api/v1/models" | python3 -c "import sys,json; print(\"\\n\".join(m[\"id\"] for m in json.load(sys.stdin)[\"data\"][:25]))"'),
     ]),
    ("together", "together://", "ai", "Together AI REST API driver for models & fine-tuning jobs", ["curl", "$TOGETHER_API_KEY"],
     'test -n "$TOGETHER_API_KEY" && curl -fsSL -H "Authorization: Bearer $TOGETHER_API_KEY" "https://api.together.xyz/v1/models" | head -c 500 || echo "Set TOGETHER_API_KEY"', [
         ("models", "read", "List available Together AI models", 'curl -fsSL -H "Authorization: Bearer $TOGETHER_API_KEY" "https://api.together.xyz/v1/models" | head -c 1500'),
     ]),
    ("elevenlabs", "elevenlabs://", "ai", "ElevenLabs Voice AI REST API driver for quota & voices", ["curl", "$ELEVENLABS_API_KEY"],
     'test -n "$ELEVENLABS_API_KEY" && curl -fsSL -H "xi-api-key: $ELEVENLABS_API_KEY" "https://api.elevenlabs.io/v1/user/subscription" || echo "Set ELEVENLABS_API_KEY"', [
         ("voices", "read", "List available ElevenLabs voices", 'curl -fsSL -H "xi-api-key: $ELEVENLABS_API_KEY" "https://api.elevenlabs.io/v1/voices" | python3 -c "import sys,json; print(\"\\n\".join(v[\"name\"]+\" (\"+v[\"voice_id\"]+\")\" for v in json.load(sys.stdin)[\"voices\"][:25]))"'),
         ("quota", "read", "Show character quota and billing tier", 'curl -fsSL -H "xi-api-key: $ELEVENLABS_API_KEY" "https://api.elevenlabs.io/v1/user/subscription"'),
     ]),
    ("wandb", "wandb://", "ai", "Weights & Biases ML experiment tracking CLI driver", ["wandb"],
     "wandb status", [
         ("status", "read", "Show W&B login & project status", "wandb status"),
         ("sync", "mutate", "Sync offline W&B run dir in target", 'wandb sync "$TAPY_TARGET"'),
     ]),
    ("mlflow", "mlflow://", "ai", "MLflow experiment & model registry CLI driver", ["mlflow"],
     "mlflow --version", [
         ("experiments", "read", "List MLflow experiments", "mlflow experiments search"),
         ("runs", "read", "List runs for experiment ID target", 'mlflow runs list --experiment-id "${TAPY_TARGET:-0}"'),
     ]),
    ("modal", "modal://", "ai", "Modal serverless GPU cloud CLI driver for apps, volumes & deploys", ["modal"],
     "modal app list", [
         ("apps", "read", "List running Modal apps", "modal app list"),
         ("volumes", "read", "List Modal volumes", "modal volume list"),
         ("deploy", "mutate", "Deploy Modal Python app in target", 'modal deploy "$TAPY_TARGET"'),
         ("stop", "destructive", "Stop Modal app ID in target", 'modal app stop "$TAPY_TARGET"'),
     ]),
    ("vllm", "vllm://", "ai", "vLLM OpenAI-compatible local GPU inference server driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/v1/models"', [
         ("models", "read", "List models served by vLLM endpoint", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/v1/models"'),
         ("metrics", "read", "Read Prometheus metrics from vLLM server", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8000}/metrics" | head -n 40'),
     ]),

    # ── 12. DNS, Networking, Tunnels & Proxies (10) ──────────────────────────
    ("ngrok", "ngrok://", "network", "ngrok local tunnel inspector API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:4040}/api/tunnels"', [
         ("tunnels", "read", "List active ngrok public tunnel URLs", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:4040}/api/tunnels"'),
         ("requests", "read", "List recent captured HTTP requests", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:4040}/api/requests/http?limit=15"'),
     ]),
    ("cloudflared", "cftunnel://", "network", "Cloudflare Tunnel (cloudflared) CLI driver", ["cloudflared"],
     "cloudflared tunnel list", [
         ("tunnels", "read", "List Cloudflare Tunnels", "cloudflared tunnel list"),
         ("info", "read", "Show active connections for tunnel in target", 'cloudflared tunnel info "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Cloudflare Tunnel in target", 'cloudflared tunnel delete -f "$TAPY_TARGET"'),
     ]),
    ("wireguard", "wg://", "network", "WireGuard VPN interface status & handshake driver", ["wg"],
     "wg show", [
         ("show", "read", "Show WireGuard interfaces, peers & handshakes", "wg show"),
         ("up", "mutate", "Bring up WireGuard interface in target", 'wg-quick up "$TAPY_TARGET"'),
         ("down", "destructive", "Bring down WireGuard interface in target", 'wg-quick down "$TAPY_TARGET"'),
     ]),
    ("caddy", "caddy://", "network", "Caddy reverse proxy admin API & config validation driver", ["caddy"],
     "caddy version", [
         ("config", "read", "Read live Caddy JSON config via admin API", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:2019}/config/" | head -c 1500'),
         ("validate", "read", "Validate Caddyfile in target", 'caddy validate --config "${TAPY_TARGET:-Caddyfile}"'),
         ("reload", "mutate", "Zero-downtime reload Caddyfile in target", 'caddy reload --config "${TAPY_TARGET:-Caddyfile}"'),
     ]),
    ("nginx", "nginx://", "network", "NGINX config testing & zero-downtime reload driver", ["nginx"],
     "nginx -v 2>&1", [
         ("test", "read", "Test NGINX configuration syntax", "nginx -t 2>&1"),
         ("reload", "mutate", "Gracefully reload NGINX workers", "nginx -s reload"),
         ("stop", "destructive", "Stop NGINX master process", "nginx -s quit"),
     ]),
    ("traefik", "traefik://", "network", "Traefik proxy API driver for routers, services & middleware", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/api/overview"', [
         ("overview", "read", "Show Traefik router & service health overview", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/api/overview"'),
         ("routers", "read", "List active HTTP routers", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/api/http/routers"'),
         ("services", "read", "List active HTTP backend services", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/api/http/services"'),
     ]),
    ("haproxy", "haproxy://", "network", "HAProxy config validation & version CLI driver", ["haproxy"],
     "haproxy -v | head -n 2", [
         ("check", "read", "Validate HAProxy config file in target", 'haproxy -c -f "${TAPY_TARGET:-/etc/haproxy/haproxy.cfg}"'),
     ]),
    ("dig", "dns://", "network", "DNS record & propagation lookup driver (dig)", ["dig"],
     'dig +short "${TAPY_TARGET:-example.com}" A', [
         ("a", "read", "Query A records for domain in target", 'dig +short "$TAPY_TARGET" A'),
         ("mx", "read", "Query MX mail records for domain in target", 'dig +short "$TAPY_TARGET" MX'),
         ("txt", "read", "Query TXT/SPF/DKIM records for domain in target", 'dig +short "$TAPY_TARGET" TXT'),
         ("trace", "read", "Trace full DNS delegation path for domain in target", 'dig +trace "$TAPY_TARGET" | head -n 40'),
     ]),
    ("whois", "whois://", "network", "Domain & IP WHOIS registration lookup driver", ["whois"],
     'whois "${TAPY_TARGET:-example.com}" | head -n 30', [
         ("lookup", "read", "Query WHOIS record for domain or IP in target", 'whois "$TAPY_TARGET" | head -n 50'),
     ]),
    ("iperf", "iperf://", "network", "iperf3 network bandwidth benchmark driver", ["iperf3"],
     "iperf3 --version | head -n 2", [
         ("test", "read", "Run 5-second throughput test against server in target", 'iperf3 -c "$TAPY_TARGET" -t 5'),
     ]),

    # ── 13. Build, Lint, Test & Load Testing (12) ────────────────────────────
    ("bazel", "bazel://", "build", "Bazel monorepo build & query CLI driver", ["bazel"],
     "bazel version", [
         ("query", "read", "Query Bazel build targets", 'bazel query "${TAPY_TARGET:-//...}" | head -n 40'),
         ("test", "read", "Run Bazel tests for target", 'bazel test "${TAPY_TARGET:-//...}"'),
         ("build", "mutate", "Build Bazel target", 'bazel build "${TAPY_TARGET:-//...}"'),
         ("clean", "destructive", "Expunge Bazel build cache", "bazel clean --expunge"),
     ]),
    ("gradle", "gradle://", "build", "Gradle JVM/Android build & task runner driver", ["gradle"],
     "gradle --version | head -n 6", [
         ("tasks", "read", "List Gradle tasks", "gradle tasks --quiet"),
         ("test", "read", "Run Gradle test suite", "gradle test"),
         ("build", "mutate", "Build project with Gradle", "gradle build"),
     ]),
    ("maven", "mvn://", "build", "Apache Maven JVM build & dependency tree driver", ["mvn"],
     "mvn --version | head -n 3", [
         ("deps", "read", "Print Maven dependency tree", "mvn dependency:tree -q"),
         ("test", "read", "Run Maven unit tests", "mvn test -q"),
         ("package", "mutate", "Package Maven artifact", "mvn package -DskipTests -q"),
     ]),
    ("just", "just://", "build", "just command runner driver for listing & running recipes", ["just"],
     "just --list", [
         ("list", "read", "List all justfile recipes", "just --list"),
         ("run", "mutate", "Run recipe named in target", 'just "$TAPY_TARGET" $TAPY_PAYLOAD'),
     ]),
    ("make", "make://", "build", "GNU Make dry-run & target execution driver", ["make"],
     "make --version | head -n 2", [
         ("dry_run", "read", "Dry-run Make target without executing commands", 'make -n "${TAPY_TARGET:-all}"'),
         ("run", "mutate", "Run Make target", 'make "${TAPY_TARGET:-all}"'),
     ]),
    ("cmake", "cmake://", "build", "CMake C/C++ build system driver", ["cmake"],
     "cmake --version | head -n 2", [
         ("build", "mutate", "Build CMake directory in target", 'cmake --build "${TAPY_TARGET:-build}"'),
         ("test", "read", "Run CTest suite in build dir target", 'ctest --test-dir "${TAPY_TARGET:-build}" --output-on-failure'),
     ]),
    ("pytest", "pytest://", "build", "pytest Python test runner & collection driver", ["pytest"],
     "pytest --version", [
         ("collect", "read", "List discovered pytest test cases", 'pytest --collect-only -q "${TAPY_TARGET:-.}"'),
         ("run", "read", "Run pytest on target path/filter", 'pytest -q "${TAPY_TARGET:-.}" ${TAPY_PAYLOAD:+-k "$TAPY_PAYLOAD"}'),
     ]),
    ("playwright", "playwright://", "build", "Playwright E2E test suite runner driver", ["npx"],
     "npx playwright --version", [
         ("list", "read", "List Playwright test cases", "npx playwright test --list"),
         ("test", "read", "Run Playwright test suite", 'npx playwright test ${TAPY_TARGET:+"$TAPY_TARGET"}'),
     ]),
    ("k6", "k6://", "build", "Grafana k6 load testing CLI driver", ["k6"],
     "k6 version", [
         ("smoke", "read", "Run 1-VU 10s smoke test on script in target", 'k6 run --vus 1 --duration 10s "$TAPY_TARGET"'),
         ("run", "mutate", "Run full k6 load test script in target", 'k6 run "$TAPY_TARGET"'),
     ]),
    ("wrk", "wrk://", "build", "wrk HTTP benchmarking CLI driver", ["wrk"],
     "wrk --version", [
         ("bench", "read", "Run 5-second HTTP benchmark against URL target", 'wrk -t2 -c10 -d5s "$TAPY_TARGET"'),
     ]),
    ("biome", "biome://", "build", "Biome ultra-fast JS/TS linter & formatter driver", ["biome"],
     "biome --version", [
         ("check", "read", "Check formatting & lint issues in target", 'biome check "${TAPY_TARGET:-.}"'),
         ("fix", "mutate", "Auto-fix lint & formatting in target", 'biome check --write "${TAPY_TARGET:-.}"'),
     ]),
    ("ruff", "ruff://", "build", "Ruff ultra-fast Python linter & formatter driver", ["ruff"],
     "ruff --version", [
         ("check", "read", "Lint Python files in target", 'ruff check "${TAPY_TARGET:-.}"'),
         ("fix", "mutate", "Auto-fix lint & format Python files in target", 'ruff check --fix "${TAPY_TARGET:-.}" && ruff format "${TAPY_TARGET:-.}"'),
     ]),

    # ── 14. Media, Documents, Graphics & Video (10) ──────────────────────────
    ("ffmpeg", "ffmpeg://", "media", "FFmpeg media probe, transcode & thumbnail extraction driver", ["ffmpeg"],
     "ffmpeg -version | head -n 2", [
         ("probe", "read", "Inspect video/audio streams & duration of file in target", 'ffprobe -v error -show_format -show_streams -of default=noprint_wrappers=1 "$TAPY_TARGET"'),
         ("thumbnail", "mutate", "Extract PNG frame at 1s from target to payload path", 'ffmpeg -y -ss 1 -i "$TAPY_TARGET" -vframes 1 "${TAPY_PAYLOAD:-/tmp/thumb.png}"'),
         ("to_mp4", "mutate", "Convert target video to web-safe H.264 MP4 at payload path", 'ffmpeg -y -i "$TAPY_TARGET" -c:v libx264 -pix_fmt yuv420p -movflags +faststart "${TAPY_PAYLOAD:-out.mp4}"'),
     ]),
    ("imagemagick", "magick://", "media", "ImageMagick image inspection, resize & format conversion driver", ["magick"],
     "magick -version | head -n 2", [
         ("identify", "read", "Read dimensions, format & colorspace of image target", 'magick identify "$TAPY_TARGET"'),
         ("resize", "mutate", "Resize image target (payload: WxH out.png)", 'magick "$TAPY_TARGET" -resize $TAPY_PAYLOAD'),
     ]),
    ("yt-dlp", "ytdlp://", "media", "yt-dlp video metadata, formats & transcript extractor driver", ["yt-dlp"],
     "yt-dlp --version", [
         ("info", "read", "Inspect title, duration & channel for URL target", 'yt-dlp --skip-download --print "%(title)s | %(duration_string)s | %(uploader)s" "$TAPY_TARGET"'),
         ("formats", "read", "List available video/audio formats for URL target", 'yt-dlp -F "$TAPY_TARGET"'),
         ("download", "mutate", "Download media from URL target", 'yt-dlp "$TAPY_TARGET"'),
     ]),
    ("pandoc", "pandoc://", "media", "Pandoc universal document converter (Markdown, DOCX, PDF, HTML)", ["pandoc"],
     "pandoc --version | head -n 2", [
         ("convert", "mutate", "Convert input file target to output path in payload", 'pandoc "$TAPY_TARGET" -o "$TAPY_PAYLOAD"'),
     ]),
    ("graphviz", "dot://", "media", "Graphviz DOT diagram rendering CLI driver", ["dot"],
     "dot -V 2>&1", [
         ("svg", "mutate", "Render DOT file target to SVG at payload path", 'dot -Tsvg "$TAPY_TARGET" -o "${TAPY_PAYLOAD:-graph.svg}"'),
         ("png", "mutate", "Render DOT file target to PNG at payload path", 'dot -Tpng "$TAPY_TARGET" -o "${TAPY_PAYLOAD:-graph.png}"'),
     ]),
    ("mermaid", "mermaid://", "media", "Mermaid CLI (mmdc) diagram rendering driver", ["mmdc"],
     "mmdc --version", [
         ("render", "mutate", "Render Mermaid .mmd file target to SVG/PNG in payload", 'mmdc -i "$TAPY_TARGET" -o "${TAPY_PAYLOAD:-diagram.svg}"'),
     ]),
    ("tesseract", "ocr://", "media", "Tesseract offline OCR text extraction CLI driver", ["tesseract"],
     "tesseract --version | head -n 2", [
         ("read", "read", "Extract plain text from image file in target", 'tesseract "$TAPY_TARGET" stdout --psm 6 2>/dev/null'),
     ]),
    ("exiftool", "exif://", "media", "ExifTool photo/video/PDF metadata reader & privacy scrubber", ["exiftool"],
     "exiftool -ver", [
         ("read", "read", "Read EXIF/XMP metadata from file in target", 'exiftool "$TAPY_TARGET"'),
         ("strip", "destructive", "Strip all EXIF metadata in place from file in target", 'exiftool -all= -overwrite_original "$TAPY_TARGET"'),
     ]),
    ("whisper", "whisper://", "media", "OpenAI Whisper local audio transcription CLI driver", ["whisper"],
     "whisper --help | head -n 5", [
         ("transcribe", "mutate", "Transcribe audio file in target to text", 'whisper "$TAPY_TARGET" --model "${TAPY_PAYLOAD:-base}" --output_format txt'),
     ]),
    ("sox", "sox://", "media", "SoX audio statistics & format conversion CLI driver", ["sox"],
     "sox --version", [
         ("stat", "read", "Inspect audio duration, sample rate & channels in target", 'soxi "$TAPY_TARGET"'),
         ("convert", "mutate", "Convert audio file target to payload path", 'sox "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
     ]),

    # ── 15. Smart Home, Mobile, Hardware & Desktop (20) ──────────────────────
    ("homeassistant", "ha://", "iot", "Home Assistant REST API driver for sensors & smart devices", ["curl", "$HA_URL", "$HA_TOKEN"],
     'test -n "$HA_URL" && curl -fsSL -H "Authorization: Bearer $HA_TOKEN" "$HA_URL/api/" || echo "Set HA_URL and HA_TOKEN"', [
         ("state", "read", "Read state of entity ID in target", 'curl -fsSL -H "Authorization: Bearer $HA_TOKEN" "$HA_URL/api/states/$TAPY_TARGET"'),
         ("states", "read", "List all Home Assistant entities", 'curl -fsSL -H "Authorization: Bearer $HA_TOKEN" "$HA_URL/api/states"'),
         ("toggle", "mutate", "Toggle entity ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $HA_TOKEN" -H "Content-Type: application/json" -d "{\\"entity_id\\":\\"$TAPY_TARGET\\"}" "$HA_URL/api/services/homeassistant/toggle"'),
         ("turn_off", "mutate", "Turn off entity ID in target", 'curl -fsSL -X POST -H "Authorization: Bearer $HA_TOKEN" -H "Content-Type: application/json" -d "{\\"entity_id\\":\\"$TAPY_TARGET\\"}" "$HA_URL/api/services/homeassistant/turn_off"'),
     ]),
    ("adb", "adb://", "mobile", "Android Debug Bridge (adb) driver for devices, logcat & screenshots", ["adb"],
     "adb devices -l", [
         ("devices", "read", "List connected Android devices & emulators", "adb devices -l"),
         ("logcat", "read", "Dump last 80 lines of Android logcat", "adb logcat -d -t 80"),
         ("packages", "read", "List installed third-party Android packages", "adb shell pm list packages -3"),
         ("install", "mutate", "Install APK file in target", 'adb install -r "$TAPY_TARGET"'),
         ("uninstall", "destructive", "Uninstall package ID in target", 'adb uninstall "$TAPY_TARGET"'),
     ]),
    ("ios-sim", "simctl://", "mobile", "Apple Xcode iOS Simulator (xcrun simctl) driver", ["xcrun"],
     "xcrun simctl list devices booted", [
         ("devices", "read", "List available iOS Simulators", "xcrun simctl list devices available"),
         ("boot", "mutate", "Boot simulator UDID/name in target", 'xcrun simctl boot "$TAPY_TARGET"'),
         ("openurl", "mutate", "Open deep link URL in payload on booted simulator", 'xcrun simctl openurl booted "$TAPY_PAYLOAD"'),
         ("erase", "destructive", "Erase all content and settings on simulator target", 'xcrun simctl erase "$TAPY_TARGET"'),
     ]),
    ("fastlane", "fastlane://", "mobile", "Fastlane iOS & Android release automation CLI driver", ["fastlane"],
     "fastlane --version | head -n 4", [
         ("lanes", "read", "List available Fastlane lanes", "fastlane lanes"),
         ("run", "mutate", "Run Fastlane lane named in target", 'fastlane "$TAPY_TARGET"'),
     ]),
    ("flutter", "flutter://", "mobile", "Flutter cross-platform SDK diagnostics, devices & test driver", ["flutter"],
     "flutter --version && flutter devices", [
         ("doctor", "read", "Run flutter doctor environment diagnostics", "flutter doctor"),
         ("devices", "read", "List connected Flutter devices", "flutter devices"),
         ("test", "read", "Run Flutter tests", "flutter test"),
         ("clean", "destructive", "Clean Flutter build artifacts", "flutter clean"),
     ]),
    ("expo", "expo://", "mobile", "Expo & EAS CLI driver for builds, updates & project status", ["eas"],
     "eas whoami && eas project:info", [
         ("builds", "read", "List recent EAS builds", "eas build:list --limit 10"),
         ("updates", "read", "List recent EAS OTA updates", "eas update:list --limit 10"),
         ("build", "mutate", "Start EAS build for platform in target (ios/android/all)", 'eas build --platform "${TAPY_TARGET:-all}" --non-interactive'),
     ]),
    ("obsidian", "obsidian://", "desktop", "Obsidian local Markdown vault search & daily note driver", ["rg"],
     'test -d "${OBSIDIAN_VAULT:-$TAPY_TARGET}" && ls "${OBSIDIAN_VAULT:-$TAPY_TARGET}" | head -n 20 || echo "Set OBSIDIAN_VAULT or pass vault path in target"', [
         ("search", "read", "Search notes in vault for payload query", 'rg -n -i --max-count 5 "$TAPY_PAYLOAD" "${OBSIDIAN_VAULT:-$TAPY_TARGET}"'),
         ("recent", "read", "List 15 most recently modified Markdown notes", 'find "${OBSIDIAN_VAULT:-$TAPY_TARGET}" -name "*.md" -type f -print0 | xargs -0 ls -t | head -n 15'),
     ]),
    ("tmux", "tmux://", "desktop", "tmux terminal multiplexer driver for sessions, panes & capture", ["tmux"],
     "tmux ls", [
         ("sessions", "read", "List active tmux sessions", "tmux ls"),
         ("capture", "read", "Capture visible output of pane target", 'tmux capture-pane -p -t "$TAPY_TARGET"'),
         ("send", "mutate", "Send keys in payload to pane target", 'tmux send-keys -t "$TAPY_TARGET" "$TAPY_PAYLOAD" Enter'),
         ("kill_session", "destructive", "Kill tmux session named in target", 'tmux kill-session -t "$TAPY_TARGET"'),
     ]),
    ("zellij", "zellij://", "desktop", "Zellij Rust terminal workspace driver", ["zellij"],
     "zellij list-sessions", [
         ("sessions", "read", "List active Zellij sessions", "zellij list-sessions"),
         ("kill_session", "destructive", "Kill Zellij session named in target", 'zellij kill-session "$TAPY_TARGET"'),
     ]),
    ("systemd", "systemd://", "desktop", "Linux systemd (systemctl) service status, logs & restarts", ["systemctl"],
     "systemctl --failed", [
         ("status", "read", "Show status of systemd unit in target", 'systemctl status "$TAPY_TARGET" --no-pager'),
         ("logs", "read", "Show recent journalctl logs for unit in target", 'journalctl -u "$TAPY_TARGET" -n 60 --no-pager'),
         ("restart", "mutate", "Restart systemd unit in target", 'systemctl restart "$TAPY_TARGET"'),
         ("stop", "destructive", "Stop systemd unit in target", 'systemctl stop "$TAPY_TARGET"'),
     ]),
    ("launchd", "launchd://", "desktop", "macOS launchd (launchctl) LaunchAgent inspection driver", ["launchctl"],
     "launchctl list | head -n 25", [
         ("list", "read", "List user LaunchAgents matching payload", 'launchctl list | grep -i "${TAPY_PAYLOAD:-.}" | head -n 30'),
         ("print", "read", "Inspect service label in target", 'launchctl print "gui/$(id -u)/$TAPY_TARGET" | head -n 40'),
         ("kickstart", "mutate", "Restart LaunchAgent label in target", 'launchctl kickstart -k "gui/$(id -u)/$TAPY_TARGET"'),
     ]),
    ("spotify", "spotify://", "desktop", "macOS Spotify desktop playback controller via osascript", ["osascript"],
     'osascript -e \'tell application "Spotify" to (name of current track & " — " & artist of current track & " [" & player state & "]")\'', [
         ("status", "read", "Show current Spotify track & state", 'osascript -e \'tell application "Spotify" to (name of current track & " — " & artist of current track & " [" & player state & "]")\''),
         ("playpause", "mutate", "Toggle Spotify play/pause", 'osascript -e \'tell application "Spotify" to playpause\''),
         ("next", "mutate", "Skip to next Spotify track", 'osascript -e \'tell application "Spotify" to next track\''),
     ]),
    ("raycast", "raycast://", "desktop", "macOS Raycast deep-link command launcher driver", ["open"],
     'test -d "/Applications/Raycast.app" && echo "Raycast installed" || echo "Raycast not found"', [
         ("open", "mutate", "Open Raycast deep link path in target (e.g. extensions/...)", 'open "raycast://$TAPY_TARGET"'),
     ]),
    ("tailscale-funnel", "funnel://", "network", "Tailscale Serve & Funnel HTTPS ingress inspection driver", ["tailscale"],
     "tailscale funnel status", [
         ("status", "read", "Show active Tailscale Funnel & Serve routes", "tailscale funnel status"),
         ("reset", "destructive", "Reset all Tailscale Funnel routes", "tailscale funnel reset"),
     ]),
    ("esptool", "esp://", "iot", "Espressif ESP32/ESP8266 (esptool.py) chip info & flash driver", ["esptool.py"],
     "esptool.py version", [
         ("chip_id", "read", "Read chip ID & MAC from serial port in target", 'esptool.py --port "$TAPY_TARGET" chip_id'),
         ("erase_flash", "destructive", "Erase entire flash on ESP chip at port target", 'esptool.py --port "$TAPY_TARGET" erase_flash'),
     ]),
    ("pio", "pio://", "iot", "PlatformIO embedded firmware build, device list & upload driver", ["pio"],
     "pio device list", [
         ("devices", "read", "List connected microcontroller serial devices", "pio device list"),
         ("build", "mutate", "Compile PlatformIO firmware", "pio run"),
         ("upload", "destructive", "Flash compiled firmware to microcontroller", "pio run --target upload"),
     ]),
    ("rpi-gpio", "gpio://", "iot", "Raspberry Pi libgpiod (gpiodetect/gpioget/gpioset) hardware pin driver", ["gpiodetect"],
     "gpiodetect", [
         ("chips", "read", "List GPIO chips", "gpiodetect"),
         ("info", "read", "Show pin names & usage for chip in target", 'gpioinfo "${TAPY_TARGET:-gpiochip0}"'),
         ("get", "read", "Read GPIO line in payload on chip target", 'gpioget "${TAPY_TARGET:-gpiochip0}" "$TAPY_PAYLOAD"'),
     ]),
    ("hue", "hue://", "iot", "Philips Hue local Bridge REST API driver for lights & scenes", ["curl", "$HUE_BRIDGE_IP", "$HUE_USERNAME"],
     'test -n "$HUE_BRIDGE_IP" && curl -fsSL "http://$HUE_BRIDGE_IP/api/$HUE_USERNAME/lights" | head -c 500 || echo "Set HUE_BRIDGE_IP and HUE_USERNAME"', [
         ("lights", "read", "List Hue lights & current state", 'curl -fsSL "http://$HUE_BRIDGE_IP/api/$HUE_USERNAME/lights"'),
         ("on", "mutate", "Turn on Hue light ID in target", 'curl -fsSL -X PUT -d "{\\"on\\":true}" "http://$HUE_BRIDGE_IP/api/$HUE_USERNAME/lights/$TAPY_TARGET/state"'),
         ("off", "mutate", "Turn off Hue light ID in target", 'curl -fsSL -X PUT -d "{\\"on\\":false}" "http://$HUE_BRIDGE_IP/api/$HUE_USERNAME/lights/$TAPY_TARGET/state"'),
     ]),
    ("octoprint", "octoprint://", "iot", "OctoPrint 3D printer REST API driver for job progress & temps", ["curl", "$OCTOPRINT_URL", "$OCTOPRINT_API_KEY"],
     'test -n "$OCTOPRINT_URL" && curl -fsSL -H "X-Api-Key: $OCTOPRINT_API_KEY" "$OCTOPRINT_URL/api/printer" | head -c 500 || echo "Set OCTOPRINT_URL and OCTOPRINT_API_KEY"', [
         ("job", "read", "Show current 3D print job progress", 'curl -fsSL -H "X-Api-Key: $OCTOPRINT_API_KEY" "$OCTOPRINT_URL/api/job"'),
         ("pause", "mutate", "Pause current 3D print job", 'curl -fsSL -X POST -H "X-Api-Key: $OCTOPRINT_API_KEY" -H "Content-Type: application/json" -d "{\\"command\\":\\"pause\\",\\"action\\":\\"pause\\"}" "$OCTOPRINT_URL/api/job"'),
         ("cancel", "destructive", "Cancel active 3D print job", 'curl -fsSL -X POST -H "X-Api-Key: $OCTOPRINT_API_KEY" -H "Content-Type: application/json" -d "{\\"command\\":\\"cancel\\"}" "$OCTOPRINT_URL/api/job"'),
     ]),
    ("klipper", "klipper://", "iot", "Klipper Moonraker 3D printer REST API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:7125}/printer/info"', [
         ("info", "read", "Read Klipper printer state & firmware version", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:7125}/printer/info"'),
         ("emergency_stop", "destructive", "Trigger Klipper emergency stop (M112)", 'curl -fsSL -X POST "http://${TAPY_TARGET:-127.0.0.1:7125}/printer/emergency_stop"'),
     ]),

    # ── 16. Extra Developer, SaaS, Storage, Social & Utility Drivers (20) ────
    ("minio", "minio://", "storage", "MinIO / S3-compatible CLI (mc) driver for buckets & objects", ["mc"],
     "mc alias list", [
         ("ls", "read", "List buckets or objects at alias/path in target", 'mc ls "$TAPY_TARGET"'),
         ("du", "read", "Show storage usage for alias/path in target", 'mc du "$TAPY_TARGET"'),
         ("cp", "mutate", "Copy object target to payload destination", 'mc cp "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("rm", "destructive", "Delete object at alias/path in target", 'mc rm "$TAPY_TARGET"'),
     ]),
    ("rclone", "rclone://", "storage", "rclone multi-cloud storage driver (S3, GCS, Drive, Dropbox, R2)", ["rclone"],
     "rclone listremotes", [
         ("remotes", "read", "List configured rclone cloud remotes", "rclone listremotes"),
         ("ls", "read", "List files at remote:path in target", 'rclone lsf "$TAPY_TARGET" | head -n 40'),
         ("size", "read", "Calculate total size of remote:path in target", 'rclone size "$TAPY_TARGET"'),
         ("copy", "mutate", "Copy remote:src in target to dst in payload", 'rclone copy "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("purge", "destructive", "Permanently purge remote:path in target", 'rclone purge "$TAPY_TARGET"'),
     ]),
    ("restic", "restic://", "storage", "Restic encrypted deduplicated backup CLI driver", ["restic"],
     "restic version && restic snapshots --latest 10", [
         ("snapshots", "read", "List recent Restic backup snapshots", "restic snapshots --latest 15"),
         ("check", "read", "Verify Restic repository integrity", "restic check"),
         ("backup", "mutate", "Back up directory in target", 'restic backup "$TAPY_TARGET"'),
         ("forget", "destructive", "Forget & prune snapshot ID in target", 'restic forget "$TAPY_TARGET" --prune'),
     ]),
    ("borg", "borg://", "storage", "BorgBackup deduplicating encrypted archive CLI driver", ["borg"],
     "borg --version", [
         ("list", "read", "List archives in Borg repository target", 'borg list "$TAPY_TARGET"'),
         ("info", "read", "Show archive/repo stats for target", 'borg info "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Borg archive in target", 'borg delete "$TAPY_TARGET"'),
     ]),
    ("figma", "figma://", "design", "Figma REST API driver for files, components & comments", ["curl", "$FIGMA_TOKEN"],
     'test -n "$FIGMA_TOKEN" && curl -fsSL -H "X-Figma-Token: $FIGMA_TOKEN" "https://api.figma.com/v1/me" || echo "Set FIGMA_TOKEN"', [
         ("file", "read", "Read metadata & pages of Figma file key in target", 'curl -fsSL -H "X-Figma-Token: $FIGMA_TOKEN" "https://api.figma.com/v1/files/$TAPY_TARGET?depth=2" | head -c 1500'),
         ("comments", "read", "List comments on Figma file key in target", 'curl -fsSL -H "X-Figma-Token: $FIGMA_TOKEN" "https://api.figma.com/v1/files/$TAPY_TARGET/comments"'),
     ]),
    ("cloudinary", "cloudinary://", "media", "Cloudinary Media REST API driver for usage & asset search", ["curl", "$CLOUDINARY_URL"],
     'test -n "$CLOUDINARY_URL" && echo "Cloudinary configured" || echo "Set CLOUDINARY_URL (cloudinary://key:secret@cloud)"', [
         ("usage", "read", "Check Cloudinary bandwidth & storage usage", 'curl -fsSL "https://${CLOUDINARY_URL#cloudinary://}/usage"'),
     ]),
    ("algolia", "algolia://", "data", "Algolia Search CLI driver for indices & queries", ["algolia"],
     "algolia profile list", [
         ("indices", "read", "List Algolia search indices", "algolia indices list"),
         ("search", "read", "Search index target for payload query", 'algolia objects browse "$TAPY_TARGET" | head -n 30'),
         ("clear", "destructive", "Clear all records in Algolia index target", 'algolia indices clear "$TAPY_TARGET" -y'),
     ]),
    ("sanity", "sanity://", "cms", "Sanity headless CMS CLI driver for datasets & GROQ queries", ["sanity"],
     "sanity --version && sanity projects list", [
         ("datasets", "read", "List Sanity datasets", "sanity dataset list"),
         ("query", "read", "Run GROQ query in payload", 'sanity documents query "$TAPY_PAYLOAD"'),
         ("delete_dataset", "destructive", "Delete Sanity dataset named in target", 'sanity dataset delete "$TAPY_TARGET" --force'),
     ]),
    ("contentful", "contentful://", "cms", "Contentful headless CMS CLI driver for spaces & environments", ["contentful"],
     "contentful space list", [
         ("spaces", "read", "List Contentful spaces", "contentful space list"),
         ("envs", "read", "List environments for space ID target", 'contentful space environment list --space-id "$TAPY_TARGET"'),
     ]),
    ("strapi", "strapi://", "cms", "Strapi headless CMS REST API driver for content collections", ["curl", "$STRAPI_URL", "$STRAPI_TOKEN"],
     'test -n "$STRAPI_URL" && echo "Strapi configured at $STRAPI_URL" || echo "Set STRAPI_URL and STRAPI_TOKEN"', [
         ("get", "read", "Fetch collection endpoint in target (e.g. articles)", 'curl -fsSL -H "Authorization: Bearer $STRAPI_TOKEN" "$STRAPI_URL/api/$TAPY_TARGET?pagination[limit]=15"'),
     ]),
    ("ghost", "ghost://", "cms", "Ghost CMS Content API driver for posts, tags & authors", ["curl", "$GHOST_URL", "$GHOST_CONTENT_KEY"],
     'test -n "$GHOST_URL" && curl -fsSL "$GHOST_URL/ghost/api/content/settings/?key=$GHOST_CONTENT_KEY" | head -c 500 || echo "Set GHOST_URL and GHOST_CONTENT_KEY"', [
         ("posts", "read", "List recent published Ghost posts", 'curl -fsSL "$GHOST_URL/ghost/api/content/posts/?key=$GHOST_CONTENT_KEY&limit=10&fields=title,slug,published_at"'),
         ("tags", "read", "List Ghost tags", 'curl -fsSL "$GHOST_URL/ghost/api/content/tags/?key=$GHOST_CONTENT_KEY&limit=20"'),
     ]),
    ("wordpress", "wp://", "cms", "WP-CLI WordPress management driver for plugins, posts & cache", ["wp"],
     "wp --info && wp core version", [
         ("plugins", "read", "List installed WordPress plugins", "wp plugin list"),
         ("posts", "read", "List recent WordPress posts", "wp post list --posts_per_page=15"),
         ("cache_flush", "mutate", "Flush WordPress object cache", "wp cache flush"),
         ("update_plugins", "mutate", "Update all WordPress plugins", "wp plugin update --all"),
     ]),
    ("ipfs", "ipfs://", "storage", "IPFS Kubo CLI driver for pinning, DAG inspection & peers", ["ipfs"],
     "ipfs id | head -n 10", [
         ("peers", "read", "Count connected IPFS swarm peers", "ipfs swarm peers | wc -l"),
         ("cat", "read", "Read IPFS CID in target", 'ipfs cat "$TAPY_TARGET" | head -c 2000'),
         ("pin", "mutate", "Pin IPFS CID in target", 'ipfs pin add "$TAPY_TARGET"'),
         ("unpin", "destructive", "Unpin IPFS CID in target", 'ipfs pin rm "$TAPY_TARGET"'),
     ]),
    ("hn", "hn://", "research", "Hacker News Firebase public API driver (top/new/item — zero auth)", ["curl"],
     'curl -fsSL "https://hacker-news.firebaseio.com/v0/topstories.json" | python3 -c "import sys,json; print(len(json.load(sys.stdin)), \"top stories\")"', [
         ("top", "read", "Fetch top 10 Hacker News front-page stories", 'python3 -c "import json,urllib.request; ids=json.loads(urllib.request.urlopen(\\"https://hacker-news.firebaseio.com/v0/topstories.json\\").read())[:10]; [print(f\\"{d.get(\'score\',0):>4} pts | {d.get(\'title\')} ({d.get(\'url\',\'https://news.ycombinator.com/item?id=\'+str(i))})\\") for i in ids for d in [json.loads(urllib.request.urlopen(f\\"https://hacker-news.firebaseio.com/v0/item/{i}.json\\").read())]]"'),
         ("item", "read", "Read Hacker News item JSON by ID in target", 'curl -fsSL "https://hacker-news.firebaseio.com/v0/item/$TAPY_TARGET.json"'),
     ]),
    ("arxiv", "arxiv://", "research", "arXiv public Atom API driver for searching research papers (zero auth)", ["curl"],
     'echo "arXiv public search ready — run: tapy act arxiv://search query \\"rust llm\\""', [
         ("query", "read", "Search arXiv papers by keywords in payload", 'curl -fsSL -G "https://export.arxiv.org/api/query" --data-urlencode "search_query=all:${TAPY_PAYLOAD:-rust}" --data-urlencode "max_results=8" | python3 -c "import sys,xml.etree.ElementTree as ET; r=ET.fromstring(sys.stdin.read()); ns={\\"a\\":\\"http://www.w3.org/2005/Atom\\"}; [print(e.find(\\"a:id\\",ns).text.split(\\"/\\")[-1], \\"|\\", \\" \\".join(e.find(\\"a:title\\",ns).text.split())) for e in r.findall(\\"a:entry\\",ns)]"'),
     ]),
    ("wikipedia", "wiki://", "research", "Wikipedia REST summary API driver (zero auth)", ["curl"],
     'echo "Wikipedia REST summary ready — run: tapy act wiki://Rust_(programming_language) summary"', [
         ("summary", "read", "Fetch plain summary for article title in target", 'curl -fsSL "https://en.wikipedia.org/api/rest_v1/page/summary/$TAPY_TARGET" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get(\\"title\\"), \\"\\n\\n\\", d.get(\\"extract\\"))"'),
     ]),
    ("crates", "crates://", "code", "crates.io public JSON API driver for Rust crate versions & downloads", ["curl"],
     'curl -fsSL -A "tapy-driver" "https://crates.io/api/v1/crates/${TAPY_TARGET:-tapy}" | python3 -c "import sys,json; c=json.load(sys.stdin)[\"crate\"]; print(c[\"name\"], c[\"newest_version\"], \"downloads:\", c[\"downloads\"])"', [
         ("info", "read", "Fetch crate version, downloads & description for target", 'curl -fsSL -A "tapy-driver" "https://crates.io/api/v1/crates/$TAPY_TARGET" | python3 -c "import sys,json; c=json.load(sys.stdin)[\"crate\"]; print(c[\"name\"], c[\"newest_version\"], \"downloads:\", c[\"downloads\"], \"\\n\", c[\"description\"])"'),
         ("search", "read", "Search crates.io by query in payload", 'curl -fsSL -G -A "tapy-driver" "https://crates.io/api/v1/crates" --data-urlencode "q=$TAPY_PAYLOAD" --data-urlencode "per_page=10" | python3 -c "import sys,json; [print(f\\"{c[\'name\']:<24} v{c[\'newest_version\']:<10} ({c[\'downloads\']:,} dl)\\") for c in json.load(sys.stdin)[\"crates\"]]"'),
     ]),
    ("dockerhub", "dockerhub://", "code", "Docker Hub public REST API driver for image tags & pulls", ["curl"],
     'curl -fsSL "https://hub.docker.com/v2/repositories/${TAPY_TARGET:-library/alpine}/" | head -c 500', [
         ("tags", "read", "List latest tags for repo in target (e.g. library/rust)", 'curl -fsSL "https://hub.docker.com/v2/repositories/$TAPY_TARGET/tags?page_size=12" | python3 -c "import sys,json; print(\"\\n\".join(t[\"name\"] for t in json.load(sys.stdin)[\"results\"]))"'),
     ]),
    ("weather", "weather://", "research", "wttr.in live weather & forecast driver (zero auth)", ["curl"],
     'curl -fsSL "https://wttr.in/${TAPY_TARGET:-}?format=3"', [
         ("now", "read", "Current 1-line weather for city in target", 'curl -fsSL "https://wttr.in/$TAPY_TARGET?format=3"'),
         ("forecast", "read", "Compact 3-day forecast for city in target", 'curl -fsSL "https://wttr.in/$TAPY_TARGET?0&T"'),
     ]),
    ("fx", "fx://", "payments", "Frankfurter ECB public exchange-rate API driver (zero auth)", ["curl"],
     'curl -fsSL "https://api.frankfurter.app/latest?from=${TAPY_TARGET:-USD}&to=EUR,GBP,JPY,INR"', [
         ("rates", "read", "Fetch latest FX rates from currency in target (e.g. USD)", 'curl -fsSL "https://api.frankfurter.app/latest?from=${TAPY_TARGET:-USD}&to=${TAPY_PAYLOAD:-EUR,GBP,JPY,INR,CAD}"'),
     ]),
    ("launchdarkly", "ld://", "cloud", "LaunchDarkly REST API driver for feature flags & environments", ["curl", "$LAUNCHDARKLY_TOKEN"],
     'test -n "$LAUNCHDARKLY_TOKEN" && curl -fsSL -H "Authorization: $LAUNCHDARKLY_TOKEN" "https://app.launchdarkly.com/api/v2/projects" | head -c 500 || echo "Set LAUNCHDARKLY_TOKEN"', [
         ("flags", "read", "List feature flags for project key in target", 'curl -fsSL -H "Authorization: $LAUNCHDARKLY_TOKEN" "https://app.launchdarkly.com/api/v2/flags/$TAPY_TARGET?limit=20"'),
     ]),
    ("github-actions", "gha://", "code", "GitHub Actions workflow runs, logs & dispatch driver (gh)", ["gh"],
     "gh run list --limit 10", [
         ("runs", "read", "List recent GitHub Actions workflow runs", "gh run list --limit 15"),
         ("failed", "read", "Show failed step logs for run ID in target", 'gh run view "$TAPY_TARGET" --log-failed | tail -n 80'),
         ("rerun", "mutate", "Re-run failed jobs for run ID in target", 'gh run rerun "$TAPY_TARGET" --failed'),
         ("cancel", "destructive", "Cancel active workflow run ID in target", 'gh run cancel "$TAPY_TARGET"'),
     ]),
    ("vercel-blob", "vblob://", "storage", "Vercel CLI env, domains & inspect helper driver", ["vercel"],
     "vercel whoami && vercel ls", [
         ("projects", "read", "List Vercel projects", "vercel projects ls"),
         ("domains", "read", "List Vercel domains", "vercel domains ls"),
         ("inspect", "read", "Inspect deployment URL in target", 'vercel inspect "$TAPY_TARGET"'),
         ("promote", "mutate", "Promote deployment URL in target to production", 'vercel promote "$TAPY_TARGET"'),
     ]),
    ("aws-s3", "s3://", "storage", "AWS S3 CLI driver for buckets, listing & sync", ["aws"],
     "aws s3 ls", [
         ("ls", "read", "List S3 buckets or objects at s3:// path in target", 'aws s3 ls "s3://$TAPY_TARGET"'),
         ("du", "read", "Summarize total size of bucket/prefix in target", 'aws s3 ls "s3://$TAPY_TARGET" --recursive --human-readable --summarize | tail -n 3'),
         ("cp", "mutate", "Copy local path in payload to s3:// target", 'aws s3 cp "$TAPY_PAYLOAD" "s3://$TAPY_TARGET"'),
         ("rm", "destructive", "Remove object at s3:// target", 'aws s3 rm "s3://$TAPY_TARGET"'),
     ]),
    ("aws-lambda", "lambda://", "cloud", "AWS Lambda CLI driver for functions, logs & invocations", ["aws"],
     "aws lambda list-functions --query 'Functions[].FunctionName' --output table", [
         ("list", "read", "List Lambda functions", "aws lambda list-functions --query 'Functions[].[FunctionName,Runtime,MemorySize]' --output table"),
         ("config", "read", "Read configuration for function name in target", 'aws lambda get-function-configuration --function-name "$TAPY_TARGET"'),
         ("invoke", "mutate", "Invoke Lambda function target with JSON payload", 'aws lambda invoke --function-name "$TAPY_TARGET" --payload "${TAPY_PAYLOAD:-{}}" /tmp/tapy-lambda.out && cat /tmp/tapy-lambda.out'),
         ("delete", "destructive", "Delete Lambda function named in target", 'aws lambda delete-function --function-name "$TAPY_TARGET"'),
     ]),
    ("aws-ecs", "ecs://", "cloud", "AWS ECS cluster, service & task inspection driver", ["aws"],
     "aws ecs list-clusters", [
         ("clusters", "read", "List ECS clusters", "aws ecs list-clusters"),
         ("services", "read", "List services in cluster target", 'aws ecs list-services --cluster "$TAPY_TARGET"'),
         ("force_deploy", "mutate", "Force new deployment for service in payload on cluster target", 'aws ecs update-service --cluster "$TAPY_TARGET" --service "$TAPY_PAYLOAD" --force-new-deployment'),
     ]),
    ("aws-rds", "rds://", "data", "AWS RDS database instance & snapshot CLI driver", ["aws"],
     "aws rds describe-db-instances --query 'DBInstances[].[DBInstanceIdentifier,Engine,DBInstanceStatus]' --output table", [
         ("instances", "read", "List RDS database instances", "aws rds describe-db-instances --query 'DBInstances[].[DBInstanceIdentifier,Engine,DBInstanceStatus]' --output table"),
         ("snapshots", "read", "List RDS snapshots for DB identifier target", 'aws rds describe-db-snapshots --db-instance-identifier "$TAPY_TARGET" --query "DBSnapshots[].[DBSnapshotIdentifier,Status]" --output table'),
         ("reboot", "mutate", "Reboot RDS DB instance in target", 'aws rds reboot-db-instance --db-instance-identifier "$TAPY_TARGET"'),
     ]),
    ("aws-sqs", "sqs://", "streaming", "AWS SQS queue depth & purge CLI driver", ["aws"],
     "aws sqs list-queues", [
         ("queues", "read", "List SQS queue URLs", "aws sqs list-queues"),
         ("stats", "read", "Read message counts for queue URL in target", 'aws sqs get-queue-attributes --queue-url "$TAPY_TARGET" --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible'),
         ("purge", "destructive", "Purge all messages in SQS queue URL target", 'aws sqs purge-queue --queue-url "$TAPY_TARGET"'),
     ]),
    ("aws-ecr", "ecr://", "code", "AWS ECR container registry repositories & image tags driver", ["aws"],
     "aws ecr describe-repositories --query 'repositories[].repositoryName' --output table", [
         ("repos", "read", "List ECR repositories", "aws ecr describe-repositories --query 'repositories[].repositoryName' --output table"),
         ("images", "read", "List tagged images in repo target", 'aws ecr list-images --repository-name "$TAPY_TARGET" --filter tagStatus=TAGGED'),
     ]),
    ("aws-route53", "route53://", "network", "AWS Route 53 hosted zones & DNS records CLI driver", ["aws"],
     "aws route53 list-hosted-zones --query 'HostedZones[].[Id,Name]' --output table", [
         ("zones", "read", "List Route 53 hosted zones", "aws route53 list-hosted-zones --query 'HostedZones[].[Id,Name]' --output table"),
         ("records", "read", "List DNS records in hosted zone ID target", 'aws route53 list-resource-record-sets --hosted-zone-id "$TAPY_TARGET" --max-items 30'),
     ]),
    ("aws-secrets", "awssecrets://", "security", "AWS Secrets Manager metadata & rotation driver (redacted)", ["aws"],
     "aws secretsmanager list-secrets --query 'SecretList[].Name' --output table", [
         ("list", "read", "List secret names (no values)", "aws secretsmanager list-secrets --query 'SecretList[].[Name,LastChangedDate]' --output table"),
         ("describe", "read", "Describe metadata for secret ID in target", 'aws secretsmanager describe-secret --secret-id "$TAPY_TARGET"'),
         ("rotate", "mutate", "Trigger rotation for secret ID in target", 'aws secretsmanager rotate-secret --secret-id "$TAPY_TARGET"'),
     ]),
    ("aws-cloudwatch", "cw://", "observability", "AWS CloudWatch Alarms & Logs tailing CLI driver", ["aws"],
     "aws cloudwatch describe-alarms --state-value ALARM --query 'MetricAlarms[].AlarmName' --output table", [
         ("alarms", "read", "List CloudWatch alarms currently in ALARM state", "aws cloudwatch describe-alarms --state-value ALARM --query 'MetricAlarms[].[AlarmName,StateReason]' --output table"),
         ("tail", "read", "Read recent logs from log group in target", 'aws logs tail "$TAPY_TARGET" --since 15m --format short | tail -n 60'),
     ]),
    ("gcp-gcs", "gcs://", "storage", "Google Cloud Storage (gcloud storage) bucket & object driver", ["gcloud"],
     "gcloud storage ls", [
         ("ls", "read", "List GCS buckets or objects at gs:// target", 'gcloud storage ls "gs://$TAPY_TARGET"'),
         ("du", "read", "Show storage usage for gs:// target", 'gcloud storage du -s -r "gs://$TAPY_TARGET"'),
         ("rm", "destructive", "Delete object at gs:// target", 'gcloud storage rm "gs://$TAPY_TARGET"'),
     ]),
    ("gcp-gke", "gke://", "infra", "Google Kubernetes Engine (GKE) cluster & credentials driver", ["gcloud"],
     "gcloud container clusters list", [
         ("clusters", "read", "List GKE Kubernetes clusters", "gcloud container clusters list"),
         ("node_pools", "read", "List node pools for cluster name in target", 'gcloud container node-pools list --cluster "$TAPY_TARGET"'),
     ]),
    ("gcp-pubsub", "pubsub://", "streaming", "Google Cloud Pub/Sub topics & subscriptions CLI driver", ["gcloud"],
     "gcloud pubsub topics list", [
         ("topics", "read", "List Pub/Sub topics", "gcloud pubsub topics list"),
         ("subscriptions", "read", "List Pub/Sub subscriptions", "gcloud pubsub subscriptions list"),
         ("publish", "mutate", "Publish payload message to topic in target", 'gcloud pubsub topics publish "$TAPY_TARGET" --message "$TAPY_PAYLOAD"'),
     ]),
    ("azure-aks", "aks://", "infra", "Azure Kubernetes Service (AKS) cluster inspection driver", ["az"],
     "az aks list -o table", [
         ("clusters", "read", "List AKS clusters", "az aks list -o table"),
         ("nodepools", "read", "List nodepools (target: rg/cluster)", 'az aks nodepool list --resource-group "${TAPY_TARGET%%/*}" --cluster-name "${TAPY_TARGET#*/}" -o table'),
     ]),
    ("azure-keyvault", "azkv://", "security", "Azure Key Vault secret names & certificate metadata driver", ["az"],
     "az keyvault list -o table", [
         ("vaults", "read", "List Azure Key Vaults", "az keyvault list -o table"),
         ("secrets", "read", "List secret names (no values) in vault target", 'az keyvault secret list --vault-name "$TAPY_TARGET" --query "[].name" -o table'),
     ]),
    ("cloudflare-r2", "r2://", "storage", "Cloudflare R2 object storage (wrangler r2) driver", ["wrangler"],
     "wrangler r2 bucket list", [
         ("buckets", "read", "List Cloudflare R2 buckets", "wrangler r2 bucket list"),
         ("create", "mutate", "Create R2 bucket named in target", 'wrangler r2 bucket create "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete R2 bucket named in target", 'wrangler r2 bucket delete "$TAPY_TARGET"'),
     ]),
    ("cloudflare-pages", "cfpages://", "cloud", "Cloudflare Pages projects & deployments CLI driver", ["wrangler"],
     "wrangler pages project list", [
         ("projects", "read", "List Cloudflare Pages projects", "wrangler pages project list"),
         ("deployments", "read", "List deployments for project in target", 'wrangler pages deployment list --project-name "$TAPY_TARGET"'),
         ("deploy", "mutate", "Deploy directory in payload to project target", 'wrangler pages deploy "${TAPY_PAYLOAD:-dist}" --project-name "$TAPY_TARGET"'),
     ]),
    ("fly-machines", "flym://", "cloud", "Fly.io Machines fine-grained VM status, start, stop & destroy driver", ["flyctl"],
     'flyctl machine list ${TAPY_TARGET:+-a "$TAPY_TARGET"}', [
         ("list", "read", "List Fly Machines for app in target", 'flyctl machine list -a "$TAPY_TARGET"'),
         ("start", "mutate", "Start machine ID in payload for app target", 'flyctl machine start "$TAPY_PAYLOAD" -a "$TAPY_TARGET"'),
         ("stop", "mutate", "Stop machine ID in payload for app target", 'flyctl machine stop "$TAPY_PAYLOAD" -a "$TAPY_TARGET"'),
         ("destroy", "destructive", "Destroy machine ID in payload for app target", 'flyctl machine destroy "$TAPY_PAYLOAD" -a "$TAPY_TARGET" --force'),
     ]),
    ("tailscale-dns", "tsdns://", "network", "Tailscale MagicDNS & peer status helper driver", ["tailscale"],
     "tailscale dns status", [
         ("status", "read", "Show Tailscale MagicDNS resolver status", "tailscale dns status"),
         ("whois", "read", "Show Tailscale node identity for IP in target", 'tailscale whois "$TAPY_TARGET"'),
     ]),
    ("openssl", "tls://", "security", "OpenSSL TLS certificate inspection & chain verification driver", ["openssl"],
     "openssl version", [
         ("cert", "read", "Inspect remote TLS certificate subject & expiry for host:port target", 'echo | openssl s_client -servername "${TAPY_TARGET%%:*}" -connect "${TAPY_TARGET}" 2>/dev/null | openssl x509 -noout -subject -issuer -dates'),
         ("hash", "read", "Compute SHA-256 digest of file in target", 'openssl dgst -sha256 "$TAPY_TARGET"'),
     ]),
    ("gpg", "gpg://", "security", "GnuPG key inspection & signature verification CLI driver", ["gpg"],
     "gpg --list-keys --keyid-format short", [
         ("keys", "read", "List public GPG keys", "gpg --list-keys --keyid-format short"),
         ("verify", "read", "Verify detached signature file in target", 'gpg --verify "$TAPY_TARGET"'),
     ]),
    ("age", "age://", "security", "age modern file encryption CLI driver", ["age"],
     "age --version", [
         ("encrypt", "mutate", "Encrypt file target with recipient in payload", 'age -r "$TAPY_PAYLOAD" -o "$TAPY_TARGET.age" "$TAPY_TARGET"'),
     ]),
    ("jq", "jq://", "data", "jq JSON query & transformation driver for local files", ["jq"],
     "jq --version", [
         ("query", "read", "Run jq filter in payload on JSON file target", 'jq "${TAPY_PAYLOAD:-.}" "$TAPY_TARGET"'),
         ("keys", "read", "List top-level keys of JSON file target", 'jq "keys" "$TAPY_TARGET"'),
     ]),
    ("yq", "yq://", "data", "yq YAML/TOML/XML query & inspection driver", ["yq"],
     "yq --version", [
         ("query", "read", "Run yq expression in payload on YAML file target", 'yq "${TAPY_PAYLOAD:-.}" "$TAPY_TARGET"'),
     ]),
    ("sqlite-fts", "sqldiff://", "data", "SQLite schema & table-diff inspection driver (sqlite3)", ["sqlite3"],
     "sqlite3 --version", [
         ("schema", "read", "Dump full SQLite schema for DB file target", 'sqlite3 "$TAPY_TARGET" ".schema"'),
         ("integrity", "read", "Run PRAGMA integrity_check on DB file target", 'sqlite3 "$TAPY_TARGET" "PRAGMA integrity_check;"'),
         ("vacuum", "mutate", "Compact & rebuild SQLite DB file target", 'sqlite3 "$TAPY_TARGET" "VACUUM;"'),
     ]),
    ("pg-dump", "pgdump://", "data", "PostgreSQL pg_dump schema & backup CLI driver", ["pg_dump"],
     "pg_dump --version", [
         ("schema", "read", "Dump schema-only SQL for Postgres URI in target", 'pg_dump --schema-only "$TAPY_TARGET" | head -n 120'),
         ("backup", "mutate", "Dump compressed backup of target URI to payload path", 'pg_dump -Fc "$TAPY_TARGET" -f "${TAPY_PAYLOAD:-backup.dump}"'),
     ]),
    ("mysql-dump", "mysqldump://", "data", "MySQL mysqldump schema inspection driver", ["mysqldump"],
     "mysqldump --version", [
         ("schema", "read", "Dump schema-only SQL for DB named in target", 'mysqldump --no-data "$TAPY_TARGET" | head -n 120'),
     ]),
    ("redis-bench", "redisbench://", "data", "Redis benchmark latency & throughput testing CLI driver", ["redis-benchmark"],
     "redis-benchmark --version", [
         ("quick", "read", "Run quick GET/SET benchmark against Redis host target", 'redis-benchmark -h "${TAPY_TARGET:-127.0.0.1}" -t get,ping -n 10000 -q'),
     ]),
    ("lsof", "ports://", "desktop", "Listening TCP/UDP ports & open-file inspector (lsof)", ["lsof"],
     "lsof -iTCP -sTCP:LISTEN -nP | head -n 25", [
         ("listening", "read", "List all listening TCP ports & owning PIDs", "lsof -iTCP -sTCP:LISTEN -nP"),
         ("port", "read", "Show process bound to port number in target", 'lsof -i ":$TAPY_TARGET" -nP'),
     ]),
    ("du", "disk://", "desktop", "Disk space & directory size inspector (df / du)", ["du"],
     "df -h /", [
         ("usage", "read", "Show filesystem free space", "df -h"),
         ("top", "read", "Rank largest folders inside path target", 'du -sh "${TAPY_TARGET:-.}"/* 2>/dev/null | sort -hr | head -n 20'),
     ]),
    ("cron", "cron://", "desktop", "User crontab schedule inspection driver", ["crontab"],
     "crontab -l 2>/dev/null || echo '(empty crontab)'", [
         ("list", "read", "List current user crontab entries", "crontab -l 2>/dev/null || echo '(empty crontab)'"),
     ]),
    ("rsync", "rsync://", "storage", "rsync incremental file sync driver with dry-run preview", ["rsync"],
     "rsync --version | head -n 2", [
         ("dry_run", "read", "Preview rsync transfer from target to payload", 'rsync -avzn "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("sync", "mutate", "Run rsync transfer from target to payload", 'rsync -avz "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
     ]),
    ("tar", "archive://", "storage", "Tar/gzip archive inspection & extraction driver", ["tar"],
     "tar --version | head -n 2", [
         ("list", "read", "List contents of tar/tar.gz archive in target", 'tar -tf "$TAPY_TARGET" | head -n 50'),
         ("extract", "mutate", "Extract archive target into payload directory", 'tar -xf "$TAPY_TARGET" -C "${TAPY_PAYLOAD:-.}"'),
     ]),
    ("git-lfs", "gitlfs://", "code", "Git LFS large binary asset status & lock driver", ["git-lfs"],
     "git lfs version && git lfs ls-files | head -n 20", [
         ("files", "read", "List Git LFS tracked files", "git lfs ls-files"),
         ("locks", "read", "List active Git LFS file locks", "git lfs locks"),
         ("prune", "destructive", "Prune old local Git LFS objects", "git lfs prune"),
     ]),
    ("gh-extra", "ghcli://", "code", "GitHub CLI (gh) orgs, gists, releases & notifications driver", ["gh"],
     "gh auth status", [
         ("gists", "read", "List your GitHub Gists", "gh gist list --limit 15"),
         ("releases", "read", "List releases for owner/repo in target", 'gh release list -R "$TAPY_TARGET" --limit 10'),
         ("notifications", "read", "List unread GitHub notifications", "gh api notifications --jq '.[:15][] | \"\\(.repository.full_name) | \\(.subject.title)\"'"),
     ]),
    ("uv", "uv://", "code", "Astral uv ultra-fast Python environment & package driver", ["uv"],
     "uv --version", [
         ("tree", "read", "Inspect Python dependency tree", "uv tree --depth 2"),
         ("sync", "mutate", "Sync virtual environment with lockfile", "uv sync"),
         ("cache_clean", "destructive", "Prune uv package cache", "uv cache prune"),
     ]),
    ("poetry", "poetry://", "code", "Python Poetry dependency & environment CLI driver", ["poetry"],
     "poetry --version", [
         ("show", "read", "Show installed Poetry packages", "poetry show --top-level"),
         ("check", "read", "Validate pyproject.toml", "poetry check"),
         ("install", "mutate", "Install Poetry dependencies", "poetry install"),
     ]),
    ("go-mod", "gomod://", "code", "Go module graph, test & vet CLI driver", ["go"],
     "go version", [
         ("vet", "read", "Run go vet static analysis", "go vet ./..."),
         ("test", "read", "Run Go test suite", "go test ./..."),
         ("tidy", "mutate", "Tidy go.mod and go.sum", "go mod tidy"),
     ]),
    ("bun", "bun://", "code", "Bun fast JavaScript runtime, test & bundler CLI driver", ["bun"],
     "bun --version", [
         ("test", "read", "Run Bun test suite", "bun test"),
         ("install", "mutate", "Install packages with Bun", "bun install"),
         ("build", "mutate", "Bundle entrypoint target with Bun", 'bun build "$TAPY_TARGET" --outdir dist'),
     ]),
    ("deno", "deno://", "code", "Deno TypeScript/JS runtime check, lint & test driver", ["deno"],
     "deno --version", [
         ("lint", "read", "Run Deno linter", "deno lint"),
         ("test", "read", "Run Deno tests", "deno test"),
         ("fmt", "mutate", "Format code with Deno", "deno fmt"),
     ]),
    ("zig", "zig://", "code", "Zig compiler build & test CLI driver", ["zig"],
     "zig version", [
         ("test", "read", "Run Zig build tests", "zig build test"),
         ("build", "mutate", "Build Zig project", "zig build"),
     ]),
    ("swift", "swift://", "code", "Swift Package Manager build & test CLI driver", ["swift"],
     "swift --version | head -n 2", [
         ("test", "read", "Run Swift package tests", "swift test"),
         ("build", "mutate", "Build Swift package", "swift build"),
         ("clean", "destructive", "Clean Swift .build artifacts", "swift package clean"),
     ]),
    ("dotnet", "dotnet://", "code", ".NET SDK solution build, test & package audit driver", ["dotnet"],
     "dotnet --version", [
         ("outdated", "read", "List outdated NuGet packages", "dotnet list package --outdated"),
         ("test", "read", "Run .NET unit tests", "dotnet test --nologo"),
         ("build", "mutate", "Build .NET solution", "dotnet build --nologo"),
     ]),
    ("elixir", "mix://", "code", "Elixir Mix project deps, test & compile driver", ["mix"],
     "elixir --version | tail -n 1", [
         ("deps", "read", "List Mix dependencies", "mix deps"),
         ("test", "read", "Run ExUnit test suite", "mix test"),
         ("format", "mutate", "Format Elixir codebase", "mix format"),
     ]),
    ("ruby-bundle", "bundle://", "code", "Ruby Bundler gem status & outdated inspection driver", ["bundle"],
     "ruby --version && bundle --version", [
         ("list", "read", "List bundled Ruby gems", "bundle list"),
         ("outdated", "read", "Check outdated Ruby gems", "bundle outdated || true"),
         ("install", "mutate", "Install Gemfile dependencies", "bundle install"),
     ]),
    ("composer", "composer://", "code", "PHP Composer dependency, audit & validate CLI driver", ["composer"],
     "composer --version", [
         ("validate", "read", "Validate composer.json", "composer validate"),
         ("audit", "read", "Run Composer security advisory audit", "composer audit || true"),
         ("install", "mutate", "Install Composer dependencies", "composer install"),
     ]),
    ("prisma", "prisma://", "data", "Prisma ORM schema validation, migration status & generate driver", ["npx"],
     "npx prisma --version | head -n 5", [
         ("validate", "read", "Validate schema.prisma", "npx prisma validate"),
         ("status", "read", "Show Prisma migration status", "npx prisma migrate status"),
         ("generate", "mutate", "Regenerate Prisma Client", "npx prisma generate"),
         ("reset", "destructive", "Reset database & reapply migrations", "npx prisma migrate reset --force"),
     ]),
    ("drizzle", "drizzle://", "data", "Drizzle Kit TypeScript SQL migration CLI driver", ["npx"],
     "npx drizzle-kit --version", [
         ("check", "read", "Check Drizzle migration consistency", "npx drizzle-kit check"),
         ("generate", "mutate", "Generate SQL migrations from Drizzle schema", "npx drizzle-kit generate"),
         ("push", "mutate", "Push Drizzle schema directly to DB", "npx drizzle-kit push"),
     ]),
    ("dbt", "dbt://", "data", "dbt analytics engineering SQL model build & test driver", ["dbt"],
     "dbt --version | head -n 5", [
         ("ls", "read", "List dbt models & tests", "dbt ls"),
         ("test", "read", "Run dbt data tests", "dbt test"),
         ("run", "mutate", "Run dbt models", "dbt run"),
     ]),
    ("flyway", "flyway://", "data", "Flyway SQL database migration status & migrate driver", ["flyway"],
     "flyway -v", [
         ("info", "read", "Show pending & applied Flyway migrations", "flyway info"),
         ("validate", "read", "Validate applied Flyway migration checksums", "flyway validate"),
         ("migrate", "mutate", "Apply pending Flyway migrations", "flyway migrate"),
         ("clean", "destructive", "Drop all objects in configured Flyway schemas", "flyway clean"),
     ]),
    ("liquibase", "liquibase://", "data", "Liquibase database schema changelog status & update driver", ["liquibase"],
     "liquibase --version | head -n 4", [
         ("status", "read", "Show unrun Liquibase changesets", "liquibase status"),
         ("validate", "read", "Validate Liquibase changelog", "liquibase validate"),
         ("update", "mutate", "Apply pending Liquibase changesets", "liquibase update"),
     ]),
    ("kustomize", "kustomize://", "infra", "Kustomize Kubernetes manifest overlay renderer driver", ["kustomize"],
     "kustomize version", [
         ("build", "read", "Render Kustomize manifests in target directory", 'kustomize build "${TAPY_TARGET:-.}"'),
     ]),
    ("skaffold", "skaffold://", "infra", "Skaffold Kubernetes continuous dev & deploy CLI driver", ["skaffold"],
     "skaffold version", [
         ("diagnose", "read", "Inspect Skaffold build & deploy config", "skaffold diagnose"),
         ("render", "read", "Render Kubernetes manifests", "skaffold render"),
         ("run", "mutate", "Build & deploy once with Skaffold", "skaffold run"),
     ]),
    ("tilt", "tilt://", "infra", "Tilt local Kubernetes microservice dashboard CLI driver", ["tilt"],
     "tilt version", [
         ("get", "read", "List Tilt UI resources & status", "tilt get uiresources"),
         ("trigger", "mutate", "Trigger update for Tilt resource in target", 'tilt trigger "$TAPY_TARGET"'),
     ]),
    ("crossplane", "crossplane://", "infra", "Crossplane Kubernetes control-plane CLI driver", ["crossplane"],
     "crossplane --version", [
         ("trace", "read", "Trace Crossplane resource tree in target", 'crossplane beta trace "$TAPY_TARGET"'),
     ]),
    ("velero", "velero://", "infra", "Velero Kubernetes cluster backup & restore CLI driver", ["velero"],
     "velero version --client-only && velero backup get", [
         ("backups", "read", "List Velero cluster backups", "velero backup get"),
         ("schedules", "read", "List Velero backup schedules", "velero schedule get"),
         ("create", "mutate", "Create Velero backup named in target", 'velero backup create "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Velero backup named in target", 'velero backup delete "$TAPY_TARGET" --confirm'),
     ]),
    ("kyverno", "kyverno://", "security", "Kyverno Kubernetes policy engine CLI driver", ["kyverno"],
     "kyverno version", [
         ("apply", "read", "Dry-run Kyverno policies in payload against resource target", 'kyverno apply "$TAPY_PAYLOAD" --resource "$TAPY_TARGET"'),
     ]),
    ("opa", "opa://", "security", "Open Policy Agent (OPA) Rego evaluation & test driver", ["opa"],
     "opa version", [
         ("test", "read", "Run Rego policy tests in target dir", 'opa test "${TAPY_TARGET:-.}"'),
         ("eval", "read", "Evaluate Rego query in payload", 'opa eval "$TAPY_PAYLOAD"'),
     ]),
    ("cosign", "cosign://", "security", "Sigstore Cosign container signature verification driver", ["cosign"],
     "cosign version", [
         ("verify", "read", "Verify signature of container image in target", 'cosign verify "$TAPY_TARGET"'),
         ("tree", "read", "Inspect signatures & attestations for image target", 'cosign tree "$TAPY_TARGET"'),
     ]),
    ("kubescape", "kubescape://", "security", "Kubescape Kubernetes security posture & NSA/MITRE scanner", ["kubescape"],
     "kubescape version", [
         ("scan", "read", "Scan Kubernetes cluster or manifests in target", 'kubescape scan "${TAPY_TARGET:-.}"'),
     ]),
    ("checkov", "checkov://", "security", "Checkov IaC security scanner for Terraform, K8s & Dockerfiles", ["checkov"],
     "checkov --version", [
         ("scan", "read", "Scan IaC directory in target for misconfigurations", 'checkov -d "${TAPY_TARGET:-.}" --compact --quiet'),
     ]),
    ("falco", "falco://", "security", "Falco runtime Kubernetes & Linux syscall security status driver", ["falco"],
     "falco --version", [
         ("validate", "read", "Validate Falco rules file in target", 'falco -V "$TAPY_TARGET"'),
     ]),
    ("gh-dependabot", "dependabot://", "security", "GitHub Dependabot security alerts driver (gh api)", ["gh"],
     'gh api "repos/${TAPY_TARGET}/dependabot/alerts?state=open&per_page=10" --jq ".[] | [.number, .security_advisory.severity, .dependency.package.name] | @tsv"', [
         ("alerts", "read", "List open Dependabot alerts for owner/repo target", 'gh api "repos/$TAPY_TARGET/dependabot/alerts?state=open&per_page=20" --jq ".[] | [.number, .security_advisory.severity, .dependency.package.name, .security_advisory.summary] | @tsv"'),
     ]),
    ("sonarqube", "sonar://", "code", "SonarQube REST API driver for quality gates & code smells", ["curl", "$SONAR_URL", "$SONAR_TOKEN"],
     'test -n "$SONAR_URL" && curl -fsSL -u "$SONAR_TOKEN:" "$SONAR_URL/api/system/status" || echo "Set SONAR_URL and SONAR_TOKEN"', [
         ("gate", "read", "Check quality gate status for project key target", 'curl -fsSL -u "$SONAR_TOKEN:" "$SONAR_URL/api/qualitygates/project_status?projectKey=$TAPY_TARGET"'),
         ("issues", "read", "List open issues for project key target", 'curl -fsSL -u "$SONAR_TOKEN:" "$SONAR_URL/api/issues/search?componentKeys=$TAPY_TARGET&resolved=false&ps=15"'),
     ]),
    ("codecov", "codecov://", "code", "Codecov REST API driver for repo coverage reports", ["curl", "$CODECOV_TOKEN"],
     'test -n "$CODECOV_TOKEN" && echo "Codecov API configured" || echo "Set CODECOV_TOKEN"', [
         ("coverage", "read", "Fetch coverage summary for gh/<owner>/<repo> in target", 'curl -fsSL -H "Authorization: Bearer $CODECOV_TOKEN" "https://api.codecov.io/api/v2/github/${TAPY_TARGET%%/*}/repos/${TAPY_TARGET#*/}/"'),
     ]),
    ("snyk", "snyk://", "security", "Snyk dependency, container & IaC vulnerability CLI driver", ["snyk"],
     "snyk --version", [
         ("test", "read", "Scan project dependencies for vulnerabilities", "snyk test || true"),
         ("iac", "read", "Scan IaC configs for security issues", "snyk iac test || true"),
     ]),
    ("storybook", "storybook://", "design", "Storybook UI component workbench CLI driver", ["npx"],
     "npx storybook --version", [
         ("build", "mutate", "Build static Storybook bundle", "npx storybook build"),
     ]),
    ("lighthouse", "lighthouse://", "observability", "Google Lighthouse web performance, SEO & a11y audit driver", ["npx"],
     "npx lighthouse --version", [
         ("audit", "read", "Run headless Lighthouse score audit on URL target", 'npx lighthouse "$TAPY_TARGET" --chrome-flags="--headless" --output=json --quiet | python3 -c "import sys,json; c=json.load(sys.stdin)[\"categories\"]; print({k: round(v[\"score\"]*100) for k,v in c.items()})"'),
     ]),
    ("httpie", "httpie://", "network", "HTTPie human-friendly HTTP client CLI driver", ["http"],
     "http --version", [
         ("get", "read", "Send HTTP GET to URL in target", 'http --body GET "$TAPY_TARGET"'),
         ("headers", "read", "Inspect HTTP response headers for URL target", 'http --headers GET "$TAPY_TARGET"'),
     ]),
    ("grpcurl", "grpc://", "network", "gRPC reflection & RPC inspection CLI driver (grpcurl)", ["grpcurl"],
     "grpcurl --version 2>&1", [
         ("list", "read", "List reflected gRPC services at host:port target", 'grpcurl -plaintext "$TAPY_TARGET" list'),
         ("describe", "read", "Describe gRPC symbol in payload at host:port target", 'grpcurl -plaintext "$TAPY_TARGET" describe "$TAPY_PAYLOAD"'),
     ]),
    ("websocat", "ws://", "network", "WebSocket CLI probe & message sender driver (websocat)", ["websocat"],
     "websocat --version", [
         ("send", "mutate", "Send single text message payload to ws:// URL in target", 'printf "%s\\n" "$TAPY_PAYLOAD" | websocat -n1 "$TAPY_TARGET"'),
     ]),
    ("mitmproxy", "mitm://", "network", "mitmproxy CLI traffic capture status driver", ["mitmdump"],
     "mitmdump --version | head -n 3", [
         ("version", "read", "Show mitmdump version & Python runtime", "mitmdump --version"),
     ]),
    ("tcpdump", "pcap://", "network", "Packet capture summary reader (tcpdump -r on .pcap files)", ["tcpdump"],
     "tcpdump --version 2>&1 | head -n 2", [
         ("read", "read", "Read first 40 packets from .pcap file in target", 'tcpdump -nn -c 40 -r "$TAPY_TARGET"'),
     ]),
    ("wireshark", "tshark://", "network", "Wireshark tshark .pcap protocol & stats analyzer driver", ["tshark"],
     "tshark --version | head -n 2", [
         ("stats", "read", "Show protocol hierarchy stats for .pcap file target", 'tshark -r "$TAPY_TARGET" -q -z io,phs'),
         ("http", "read", "Extract HTTP requests from .pcap file target", 'tshark -r "$TAPY_TARGET" -Y http.request -T fields -e http.host -e http.request.uri | head -n 40'),
     ]),
    ("git-cliff", "cliff://", "code", "git-cliff conventional changelog generator CLI driver", ["git-cliff"],
     "git-cliff --version", [
         ("preview", "read", "Preview unreleased changelog entries", "git-cliff --unreleased"),
         ("generate", "mutate", "Update CHANGELOG.md from git history", "git-cliff -o CHANGELOG.md"),
     ]),
    ("goreleaser", "goreleaser://", "code", "GoReleaser multi-platform release builder driver", ["goreleaser"],
     "goreleaser --version | head -n 3", [
         ("check", "read", "Validate .goreleaser.yaml configuration", "goreleaser check"),
         ("snapshot", "mutate", "Build local snapshot release without publishing", "goreleaser release --snapshot --clean"),
     ]),
    ("act", "actci://", "code", "nektos/act local GitHub Actions runner CLI driver", ["act"],
     "act --version && act -l", [
         ("list", "read", "List local GitHub Actions workflows & jobs", "act -l"),
         ("dry_run", "read", "Dry-run GitHub Actions workflow locally", "act -n"),
         ("run", "mutate", "Run GitHub Actions job in target locally", 'act -j "$TAPY_TARGET"'),
     ]),
    ("pre-commit", "precommit://", "code", "pre-commit Git hook runner & validation driver", ["pre-commit"],
     "pre-commit --version", [
         ("validate", "read", "Validate .pre-commit-config.yaml", "pre-commit validate-config"),
         ("run", "mutate", "Run all pre-commit hooks on staged files", "pre-commit run"),
     ]),
    ("direnv", "direnv://", "desktop", "direnv per-directory environment status & allow driver", ["direnv"],
     "direnv status", [
         ("status", "read", "Show direnv status for current directory", "direnv status"),
         ("allow", "mutate", "Allow .envrc in target directory", 'direnv allow "${TAPY_TARGET:-.}"'),
     ]),
    ("mise", "mise://", "desktop", "mise polyglot tool version manager CLI driver", ["mise"],
     "mise ls", [
         ("ls", "read", "List installed & active mise tool versions", "mise ls"),
         ("doctor", "read", "Run mise environment diagnostics", "mise doctor"),
         ("install", "mutate", "Install tools declared in mise.toml", "mise install"),
     ]),
    ("asdf", "asdf://", "desktop", "asdf runtime version manager CLI driver", ["asdf"],
     "asdf current", [
         ("current", "read", "Show active tool versions", "asdf current"),
         ("plugins", "read", "List installed asdf plugins", "asdf plugin list"),
         ("install", "mutate", "Install tool versions from .tool-versions", "asdf install"),
     ]),
    ("pyenv", "pyenv://", "desktop", "pyenv Python version manager CLI driver", ["pyenv"],
     "pyenv versions", [
         ("versions", "read", "List installed Python versions", "pyenv versions"),
         ("install", "mutate", "Install Python version in target", 'pyenv install -s "$TAPY_TARGET"'),
     ]),
    ("fnm", "fnm://", "desktop", "fnm fast Rust Node.js version manager driver", ["fnm"],
     "fnm list", [
         ("list", "read", "List installed Node.js versions", "fnm list"),
         ("install", "mutate", "Install Node.js version in target", 'fnm install "$TAPY_TARGET"'),
     ]),
    ("rustup", "rustup://", "code", "rustup Rust toolchain & target manager driver", ["rustup"],
     "rustup show active-toolchain && rustup target list --installed", [
         ("show", "read", "Show installed Rust toolchains & active target", "rustup show"),
         ("targets", "read", "List installed compilation targets", "rustup target list --installed"),
         ("update", "mutate", "Update installed Rust toolchains", "rustup update"),
     ]),
    ("conda", "conda://", "ai", "Conda / Mamba Python data-science environment driver", ["conda"],
     "conda env list", [
         ("envs", "read", "List Conda environments", "conda env list"),
         ("packages", "read", "List packages in env target", 'conda list -n "${TAPY_TARGET:-base}" | head -n 40'),
         ("remove_env", "destructive", "Remove Conda environment named in target", 'conda env remove -n "$TAPY_TARGET" -y'),
     ]),
    ("pixi", "pixi://", "ai", "Prefix.dev Pixi fast conda/PyPI workspace manager driver", ["pixi"],
     "pixi info", [
         ("info", "read", "Show Pixi project & environment info", "pixi info"),
         ("list", "read", "List installed Pixi packages", "pixi list"),
         ("install", "mutate", "Install Pixi environment", "pixi install"),
     ]),
    ("jupyter", "jupyter://", "ai", "Jupyter Lab/Notebook running servers & kernelspec driver", ["jupyter"],
     "jupyter server list && jupyter kernelspec list", [
         ("servers", "read", "List running Jupyter notebook servers", "jupyter server list"),
         ("kernels", "read", "List installed Jupyter kernelspecs", "jupyter kernelspec list"),
     ]),
    ("ray", "ray://", "ai", "Ray distributed AI compute cluster CLI driver", ["ray"],
     "ray status", [
         ("status", "read", "Show Ray cluster nodes, GPUs & autoscaler status", "ray status"),
         ("jobs", "read", "List submitted Ray jobs", "ray job list"),
         ("stop", "destructive", "Stop local Ray runtime processes", "ray stop"),
     ]),
    ("dvc", "dvc://", "ai", "DVC (Data Version Control) ML pipeline & dataset CLI driver", ["dvc"],
     "dvc status", [
         ("status", "read", "Show DVC data & pipeline status", "dvc status"),
         ("metrics", "read", "Show tracked ML experiment metrics", "dvc metrics show"),
         ("pull", "mutate", "Pull DVC-tracked data from remote", "dvc pull"),
         ("repro", "mutate", "Reproduce DVC pipeline stages", "dvc repro"),
     ]),
    ("duckdb-cli", "parquet://", "data", "DuckDB zero-copy Parquet/CSV/JSON SQL inspector driver", ["duckdb"],
     "duckdb --version", [
         ("describe", "read", "Describe schema of Parquet/CSV/JSON file in target", 'duckdb -c "DESCRIBE SELECT * FROM \'$TAPY_TARGET\';"'),
         ("head", "read", "Preview first 15 rows of Parquet/CSV/JSON file target", 'duckdb -c "SELECT * FROM \'$TAPY_TARGET\' LIMIT 15;"'),
         ("count", "read", "Count rows in Parquet/CSV/JSON file target", 'duckdb -c "SELECT COUNT(*) AS rows FROM \'$TAPY_TARGET\';"'),
     ]),
    ("csvkit", "csvkit://", "data", "csvkit CSV statistics, column names & SQL query driver", ["csvstat"],
     "csvstat --version", [
         ("columns", "read", "List column names of CSV file target", 'csvcut -n "$TAPY_TARGET"'),
         ("stats", "read", "Show summary statistics for CSV file target", 'csvstat --count --nulls --unique "$TAPY_TARGET"'),
     ]),
    ("notes", "notes://", "knowledge", "Local Markdown knowledge-base grep & tag index driver", ["rg"],
     'test -d "${TAPY_TARGET:-.}" && find "${TAPY_TARGET:-.}" -maxdepth 2 -name "*.md" | head -n 20', [
         ("search", "read", "Full-text search Markdown notes in target for payload", 'rg -n -i --glob "*.md" "$TAPY_PAYLOAD" "${TAPY_TARGET:-.}" | head -n 40'),
         ("tags", "read", "List #tags used across Markdown notes in target", 'rg -o --no-filename --glob "*.md" "#[a-zA-Z][a-zA-Z0-9_-]+" "${TAPY_TARGET:-.}" | sort | uniq -c | sort -nr | head -n 25'),
     ]),
    ("anki", "anki://", "knowledge", "AnkiConnect local spaced-repetition flashcards API driver", ["curl"],
     'curl -fsSL -X POST http://127.0.0.1:8765 -d "{\\"action\\":\\"version\\",\\"version\\":6}"', [
         ("decks", "read", "List Anki decks via local AnkiConnect", 'curl -fsSL -X POST http://127.0.0.1:8765 -d "{\\"action\\":\\"deckNames\\",\\"version\\":6}"'),
         ("due", "read", "Count cards due today in deck target", 'curl -fsSL -X POST http://127.0.0.1:8765 -d "{\\"action\\":\\"findCards\\",\\"version\\":6,\\"params\\":{\\"query\\":\\"deck:$TAPY_TARGET is:due\\"}}"'),
     ]),
    ("caldav", "ical://", "desktop", "macOS Calendar & Reminders quick list driver via icalBuddy", ["icalBuddy"],
     "icalBuddy -V", [
         ("today", "read", "List today's calendar events", "icalBuddy eventsToday"),
         ("upcoming", "read", "List events for the next 7 days", "icalBuddy eventsToday+7"),
     ]),
    ("todoist", "todoist://", "issues", "Todoist REST API v2 driver for projects & active tasks", ["curl", "$TODOIST_API_TOKEN"],
     'test -n "$TODOIST_API_TOKEN" && curl -fsSL -H "Authorization: Bearer $TODOIST_API_TOKEN" "https://api.todoist.com/rest/v2/projects" | head -c 500 || echo "Set TODOIST_API_TOKEN"', [
         ("projects", "read", "List Todoist projects", 'curl -fsSL -H "Authorization: Bearer $TODOIST_API_TOKEN" "https://api.todoist.com/rest/v2/projects"'),
         ("tasks", "read", "List active Todoist tasks", 'curl -fsSL -H "Authorization: Bearer $TODOIST_API_TOKEN" "https://api.todoist.com/rest/v2/tasks" | head -c 1500'),
         ("add", "mutate", "Create a Todoist task with content in payload", 'curl -fsSL -X POST -H "Authorization: Bearer $TODOIST_API_TOKEN" -H "Content-Type: application/json" "https://api.todoist.com/rest/v2/tasks" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"content\\":os.environ[\\"TAPY_PAYLOAD\\"]}))")"'),
     ]),
    ("ticktick", "ticktick://", "issues", "TickTick Open API driver for projects & task creation", ["curl", "$TICKTICK_TOKEN"],
     'test -n "$TICKTICK_TOKEN" && curl -fsSL -H "Authorization: Bearer $TICKTICK_TOKEN" "https://api.ticktick.com/open/v1/project" | head -c 500 || echo "Set TICKTICK_TOKEN"', [
         ("projects", "read", "List TickTick projects", 'curl -fsSL -H "Authorization: Bearer $TICKTICK_TOKEN" "https://api.ticktick.com/open/v1/project"'),
     ]),
    ("calcom", "calcom://", "comms", "Cal.com scheduling REST API driver for bookings & event types", ["curl", "$CALCOM_API_KEY"],
     'test -n "$CALCOM_API_KEY" && curl -fsSL "https://api.cal.com/v1/event-types?apiKey=$CALCOM_API_KEY" | head -c 500 || echo "Set CALCOM_API_KEY"', [
         ("bookings", "read", "List upcoming Cal.com bookings", 'curl -fsSL "https://api.cal.com/v1/bookings?apiKey=$CALCOM_API_KEY&status=upcoming" | head -c 1500'),
     ]),
    ("calendly", "calendly://", "comms", "Calendly REST API v2 driver for scheduled events", ["curl", "$CALENDLY_TOKEN"],
     'test -n "$CALENDLY_TOKEN" && curl -fsSL -H "Authorization: Bearer $CALENDLY_TOKEN" "https://api.calendly.com/users/me" | head -c 500 || echo "Set CALENDLY_TOKEN"', [
         ("me", "read", "Show authenticated Calendly user profile", 'curl -fsSL -H "Authorization: Bearer $CALENDLY_TOKEN" "https://api.calendly.com/users/me"'),
     ]),
    ("zoom", "zoom://", "comms", "Zoom REST API driver for upcoming meetings", ["curl", "$ZOOM_ACCESS_TOKEN"],
     'test -n "$ZOOM_ACCESS_TOKEN" && curl -fsSL -H "Authorization: Bearer $ZOOM_ACCESS_TOKEN" "https://api.zoom.us/v2/users/me" | head -c 400 || echo "Set ZOOM_ACCESS_TOKEN"', [
         ("meetings", "read", "List upcoming Zoom meetings", 'curl -fsSL -H "Authorization: Bearer $ZOOM_ACCESS_TOKEN" "https://api.zoom.us/v2/users/me/meetings?type=upcoming"'),
     ]),
    ("vimeo", "vimeo://", "media", "Vimeo REST API driver for uploaded videos & stats", ["curl", "$VIMEO_TOKEN"],
     'test -n "$VIMEO_TOKEN" && curl -fsSL -H "Authorization: Bearer $VIMEO_TOKEN" "https://api.vimeo.com/me" | head -c 400 || echo "Set VIMEO_TOKEN"', [
         ("videos", "read", "List recent Vimeo videos", 'curl -fsSL -H "Authorization: Bearer $VIMEO_TOKEN" "https://api.vimeo.com/me/videos?per_page=10&fields=name,link,duration"'),
     ]),
    ("mux", "mux://", "media", "Mux Video streaming REST API driver for assets & live streams", ["curl", "$MUX_AUTH"],
     'test -n "$MUX_AUTH" && curl -fsSL -u "$MUX_AUTH" "https://api.mux.com/video/v1/assets?limit=5" | head -c 500 || echo "Set MUX_AUTH (token_id:token_secret)"', [
         ("assets", "read", "List Mux video assets", 'curl -fsSL -u "$MUX_AUTH" "https://api.mux.com/video/v1/assets?limit=10"'),
         ("live_streams", "read", "List Mux live streams", 'curl -fsSL -u "$MUX_AUTH" "https://api.mux.com/video/v1/live-streams?limit=10"'),
     ]),
    ("firecrawl", "firecrawl://", "research", "Firecrawl web-to-Markdown scraping REST API driver", ["curl", "$FIRECRAWL_API_KEY"],
     'test -n "$FIRECRAWL_API_KEY" && echo "Firecrawl API configured" || echo "Set FIRECRAWL_API_KEY"', [
         ("scrape", "read", "Scrape URL in target to clean Markdown", 'curl -fsSL -X POST -H "Authorization: Bearer $FIRECRAWL_API_KEY" -H "Content-Type: application/json" "https://api.firecrawl.dev/v1/scrape" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"url\\":os.environ[\\"TAPY_TARGET\\"],\\"formats\\":[\\"markdown\\"]}))")" | head -c 2500'),
     ]),
    ("tavily", "tavily://", "research", "Tavily AI web search REST API driver", ["curl", "$TAVILY_API_KEY"],
     'test -n "$TAVILY_API_KEY" && echo "Tavily Search API configured" || echo "Set TAVILY_API_KEY"', [
         ("search", "read", "Run web search for query in payload", 'curl -fsSL -X POST -H "Content-Type: application/json" "https://api.tavily.com/search" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"api_key\\":os.environ[\\"TAVILY_API_KEY\\"],\\"query\\":os.environ[\\"TAPY_PAYLOAD\\"],\\"max_results\\":5}))")"'),
     ]),
    ("exa", "exa://", "research", "Exa neural web search REST API driver", ["curl", "$EXA_API_KEY"],
     'test -n "$EXA_API_KEY" && echo "Exa Search API configured" || echo "Set EXA_API_KEY"', [
         ("search", "read", "Run Exa neural search for query in payload", 'curl -fsSL -X POST -H "x-api-key: $EXA_API_KEY" -H "Content-Type: application/json" "https://api.exa.ai/search" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"query\\":os.environ[\\"TAPY_PAYLOAD\\"],\\"numResults\\":6}))")"'),
     ]),
    ("perplexity", "pplx://", "research", "Perplexity Sonar grounded search REST API driver", ["curl", "$PERPLEXITY_API_KEY"],
     'test -n "$PERPLEXITY_API_KEY" && echo "Perplexity API configured" || echo "Set PERPLEXITY_API_KEY"', [
         ("ask", "read", "Ask Perplexity Sonar a grounded question in payload", 'curl -fsSL -X POST -H "Authorization: Bearer $PERPLEXITY_API_KEY" -H "Content-Type: application/json" "https://api.perplexity.ai/chat/completions" --data-binary "$(python3 -c "import json,os; print(json.dumps({\\"model\\":\\"sonar\\",\\"messages\\":[{\\"role\\":\\"user\\",\\"content\\":os.environ[\\"TAPY_PAYLOAD\\"]}]}))" )"'),
     ]),
    ("brave-search", "bravesearch://", "research", "Brave Web Search REST API driver", ["curl", "$BRAVE_API_KEY"],
     'test -n "$BRAVE_API_KEY" && echo "Brave Search API configured" || echo "Set BRAVE_API_KEY"', [
         ("search", "read", "Search the web via Brave API for payload query", 'curl -fsSL -G -H "X-Subscription-Token: $BRAVE_API_KEY" "https://api.search.brave.com/res/v1/web/search" --data-urlencode "q=$TAPY_PAYLOAD" --data-urlencode "count=8"'),
     ]),
    ("ipinfo", "ipinfo://", "network", "IPinfo geolocation & ASN lookup driver", ["curl"],
     'curl -fsSL "https://ipinfo.io/${TAPY_TARGET:-json}"', [
         ("lookup", "read", "Look up IP geolocation, org & ASN for target IP", 'curl -fsSL "https://ipinfo.io/${TAPY_TARGET:-}/json"'),
     ]),
    ("shodan", "shodan://", "security", "Shodan internet host & port exposure lookup driver", ["curl", "$SHODAN_API_KEY"],
     'test -n "$SHODAN_API_KEY" && curl -fsSL "https://api.shodan.io/api-info?key=$SHODAN_API_KEY" || echo "Set SHODAN_API_KEY"', [
         ("host", "read", "Inspect open ports & banners for IP in target", 'curl -fsSL "https://api.shodan.io/shodan/host/$TAPY_TARGET?key=$SHODAN_API_KEY" | head -c 1500'),
     ]),
    ("virustotal", "vt://", "security", "VirusTotal v3 REST API driver for domain & hash reputation", ["curl", "$VT_API_KEY"],
     'test -n "$VT_API_KEY" && echo "VirusTotal API configured" || echo "Set VT_API_KEY"', [
         ("domain", "read", "Check VirusTotal reputation for domain in target", 'curl -fsSL -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/domains/$TAPY_TARGET" | head -c 1500'),
         ("hash", "read", "Check SHA-256 file hash in target on VirusTotal", 'curl -fsSL -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/files/$TAPY_TARGET" | head -c 1500'),
     ]),
    ("certbot", "certbot://", "security", "Let's Encrypt Certbot TLS certificate status & renewal driver", ["certbot"],
     "certbot certificates", [
         ("certificates", "read", "List managed Let's Encrypt TLS certificates & expiry", "certbot certificates"),
         ("dry_run", "read", "Test certificate renewal (dry run)", "certbot renew --dry-run"),
         ("renew", "mutate", "Renew expiring Let's Encrypt certificates", "certbot renew"),
     ]),
    ("ufw", "ufw://", "security", "Linux UFW host firewall status & rules inspection driver", ["ufw"],
     "ufw status verbose", [
         ("status", "read", "Show UFW firewall status & numbered rules", "ufw status numbered"),
         ("allow", "mutate", "Allow port/proto in target", 'ufw allow "$TAPY_TARGET"'),
         ("disable", "destructive", "Disable UFW firewall", "ufw disable"),
     ]),
    ("iptables", "iptables://", "security", "Linux iptables firewall rule listing driver (read-only)", ["iptables"],
     "iptables -L -n --line-numbers | head -n 40", [
         ("list", "read", "List iptables filter rules with line numbers", "iptables -L -n --line-numbers"),
         ("nat", "read", "List iptables NAT rules", "iptables -t nat -L -n --line-numbers"),
     ]),
    ("fail2ban", "fail2ban://", "security", "Fail2ban intrusion prevention jail status driver", ["fail2ban-client"],
     "fail2ban-client status", [
         ("status", "read", "Show active Fail2ban jails or inspect jail in target", 'fail2ban-client status ${TAPY_TARGET:+"$TAPY_TARGET"}'),
         ("unban", "mutate", "Unban IP in payload from jail target", 'fail2ban-client set "$TAPY_TARGET" unbanip "$TAPY_PAYLOAD"'),
     ]),
    ("crowdsec", "crowdsec://", "security", "CrowdSec collaborative IPS decisions & alerts CLI driver", ["cscli"],
     "cscli metrics | head -n 25", [
         ("alerts", "read", "List recent CrowdSec security alerts", "cscli alerts list"),
         ("decisions", "read", "List active CrowdSec ban decisions", "cscli decisions list"),
         ("unban", "mutate", "Remove ban for IP in target", 'cscli decisions delete --ip "$TAPY_TARGET"'),
     ]),
    ("zfs", "zfs://", "storage", "OpenZFS pool health, datasets & instant snapshots driver", ["zfs"],
     "zpool status && zfs list", [
         ("pools", "read", "Show ZFS pool health & scrub status", "zpool status"),
         ("list", "read", "List ZFS datasets & snapshots", "zfs list -t filesystem,snapshot"),
         ("snapshot", "mutate", "Create instant ZFS snapshot dataset@name in target", 'zfs snapshot "$TAPY_TARGET"'),
         ("destroy", "destructive", "Destroy ZFS snapshot/dataset in target", 'zfs destroy "$TAPY_TARGET"'),
     ]),
    ("btrfs", "btrfs://", "storage", "Linux Btrfs filesystem usage & subvolume snapshot driver", ["btrfs"],
     'btrfs filesystem df "${TAPY_TARGET:-/}"', [
         ("usage", "read", "Show Btrfs filesystem usage for mount target", 'btrfs filesystem usage "${TAPY_TARGET:-/}"'),
         ("subvolumes", "read", "List Btrfs subvolumes under target", 'btrfs subvolume list "${TAPY_TARGET:-/}"'),
         ("snapshot", "mutate", "Create read-only Btrfs snapshot from target to payload", 'btrfs subvolume snapshot -r "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
     ]),
    ("smartctl", "smart://", "desktop", "S.M.A.R.T. SSD/HDD disk health & wear inspection driver", ["smartctl"],
     "smartctl --scan", [
         ("scan", "read", "List physical disks supporting SMART", "smartctl --scan"),
         ("health", "read", "Check SMART health & wear stats for disk target", 'smartctl -H -A "$TAPY_TARGET"'),
     ]),
    ("nvidia-smi", "gpu://", "ai", "NVIDIA GPU utilization, VRAM, temperature & process driver", ["nvidia-smi"],
     "nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv", [
         ("status", "read", "Show NVIDIA GPU utilization, VRAM & temperature", "nvidia-smi"),
         ("procs", "read", "List running GPU compute processes", "nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv"),
     ]),
    ("rocm-smi", "rocm://", "ai", "AMD ROCm GPU telemetry, VRAM & power driver", ["rocm-smi"],
     "rocm-smi --showuse --showmemuse --showtemp", [
         ("status", "read", "Show AMD GPU utilization, VRAM & temperature", "rocm-smi"),
     ]),
    ("mlx", "mlx://", "ai", "Apple Silicon MLX local model & memory check driver", ["python3"],
     'python3 -c "import mlx.core as mx; print(\\"MLX\\", mx.__version__, mx.default_device())"', [
         ("info", "read", "Check MLX version & Apple Silicon Metal device info", 'python3 -c "import mlx.core as mx; print(mx.metal.device_info())"'),
     ]),
    ("llama-cpp", "llamacpp://", "ai", "llama.cpp llama-server health, slots & metrics REST driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/health"', [
         ("health", "read", "Check llama-server readiness", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/health"'),
         ("slots", "read", "Inspect active KV-cache inference slots", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/slots"'),
     ]),
    ("lmstudio", "lmstudio://", "ai", "LM Studio CLI (lms) local model server & VRAM driver", ["lms"],
     "lms status && lms ps", [
         ("ps", "read", "List models loaded in LM Studio", "lms ps"),
         ("ls", "read", "List downloaded LM Studio models", "lms ls"),
         ("load", "mutate", "Load model identifier in target", 'lms load "$TAPY_TARGET"'),
         ("unload", "mutate", "Unload model identifier in target", 'lms unload "$TAPY_TARGET"'),
     ]),
    ("comfyui", "comfyui://", "ai", "ComfyUI local image/video generation queue API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8188}/system_stats"', [
         ("stats", "read", "Show ComfyUI GPU/VRAM & queue stats", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8188}/system_stats"'),
         ("queue", "read", "Inspect running & pending ComfyUI prompts", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8188}/queue"'),
         ("interrupt", "mutate", "Interrupt current ComfyUI generation", 'curl -fsSL -X POST "http://${TAPY_TARGET:-127.0.0.1:8188}/interrupt"'),
     ]),
    ("blender", "blender://", "media", "Blender headless 3D scene info & frame rendering CLI driver", ["blender"],
     "blender --version | head -n 2", [
         ("render_frame", "mutate", "Render frame 1 of .blend file target to PNG", 'blender -b "$TAPY_TARGET" -f "${TAPY_PAYLOAD:-1}"'),
     ]),
    ("godot", "godot://", "build", "Godot Engine headless check & export CLI driver", ["godot"],
     "godot --version", [
         ("check", "read", "Validate Godot GDScript project in target", 'godot --headless --path "${TAPY_TARGET:-.}" --check-only --quit'),
     ]),
    ("unity", "unity://", "build", "Unity Hub installed editors & projects inspection driver", ["unityhub"],
     "unityhub -- --headless editors -i", [
         ("editors", "read", "List installed Unity Editor versions", "unityhub -- --headless editors -i"),
     ]),
    ("arduino-cli", "arduino://", "iot", "Arduino CLI board discovery, core list & sketch compile driver", ["arduino-cli"],
     "arduino-cli board list", [
         ("boards", "read", "List connected Arduino boards & ports", "arduino-cli board list"),
         ("cores", "read", "List installed Arduino board cores", "arduino-cli core list"),
         ("compile", "mutate", "Compile sketch in target for FQBN in payload", 'arduino-cli compile --fqbn "$TAPY_PAYLOAD" "$TAPY_TARGET"'),
     ]),
    ("gh-pages", "ghpages://", "cloud", "GitHub Pages deployment status & build info driver (gh api)", ["gh"],
     'gh api "repos/${TAPY_TARGET}/pages" --jq "{url: .html_url, status: .status, branch: .source.branch}"', [
         ("status", "read", "Show GitHub Pages URL & build status for owner/repo target", 'gh api "repos/$TAPY_TARGET/pages" --jq "{url: .html_url, status: .status, branch: .source.branch, path: .source.path}"'),
         ("builds", "read", "List recent GitHub Pages builds for owner/repo target", 'gh api "repos/$TAPY_TARGET/pages/builds" --jq ".[:8][] | [.status, .created_at, .duration] | @tsv"'),
     ]),
    ("git-worktree", "worktree://", "code", "Git worktree multi-branch checkout manager driver", ["git"],
     "git worktree list", [
         ("list", "read", "List active Git worktrees", "git worktree list"),
         ("add", "mutate", "Add worktree at path target for branch payload", 'git worktree add "$TAPY_TARGET" "$TAPY_PAYLOAD"'),
         ("remove", "destructive", "Remove Git worktree at path target", 'git worktree remove "$TAPY_TARGET"'),
     ]),
    ("gh-codespaces", "codespace://", "cloud", "GitHub Codespaces list, status, stop & delete driver (gh)", ["gh"],
     "gh codespace list", [
         ("list", "read", "List GitHub Codespaces", "gh codespace list"),
         ("stop", "mutate", "Stop Codespace name in target", 'gh codespace stop -c "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Codespace name in target", 'gh codespace delete -c "$TAPY_TARGET" --force'),
     ]),
    ("devpod", "devpod://", "cloud", "DevPod open-source devcontainer workspace CLI driver", ["devpod"],
     "devpod list", [
         ("list", "read", "List DevPod workspaces", "devpod list"),
         ("up", "mutate", "Start DevPod workspace in target", 'devpod up "$TAPY_TARGET"'),
         ("stop", "mutate", "Stop DevPod workspace in target", 'devpod stop "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete DevPod workspace in target", 'devpod delete "$TAPY_TARGET" --force'),
     ]),
    ("coder", "coder://", "cloud", "Coder self-hosted cloud dev environments CLI driver", ["coder"],
     "coder list", [
         ("list", "read", "List Coder workspaces", "coder list"),
         ("start", "mutate", "Start Coder workspace in target", 'coder start "$TAPY_TARGET"'),
         ("stop", "mutate", "Stop Coder workspace in target", 'coder stop "$TAPY_TARGET"'),
         ("delete", "destructive", "Delete Coder workspace in target", 'coder delete "$TAPY_TARGET" -y'),
     ]),
    ("gitpod", "gitpod://", "cloud", "Gitpod cloud workspace CLI driver", ["gp"],
     "gp version", [
         ("ports", "read", "List forwarded Gitpod workspace ports", "gp ports list"),
         ("url", "read", "Print workspace URL for port in target", 'gp url "$TAPY_TARGET"'),
     ]),
    ("runpod", "runpod://", "ai", "RunPod GPU cloud GraphQL API driver for pods & templates", ["curl", "$RUNPOD_API_KEY"],
     'test -n "$RUNPOD_API_KEY" && curl -fsSL -X POST "https://api.runpod.io/graphql?api_key=$RUNPOD_API_KEY" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ myself { id currentSpendPerHr } }\\"}" || echo "Set RUNPOD_API_KEY"', [
         ("pods", "read", "List active RunPod GPU pods", 'curl -fsSL -X POST "https://api.runpod.io/graphql?api_key=$RUNPOD_API_KEY" -H "Content-Type: application/json" -d "{\\"query\\":\\"{ myself { pods { id name desiredStatus runtime { gpus { id gpuUtilPercent } } } } }\\"}"'),
     ]),
    ("lambda-labs", "lambdagpu://", "ai", "Lambda Cloud GPU instances REST API driver", ["curl", "$LAMBDA_CLOUD_API_KEY"],
     'test -n "$LAMBDA_CLOUD_API_KEY" && curl -fsSL -u "$LAMBDA_CLOUD_API_KEY:" "https://cloud.lambdalabs.com/api/v1/instances" | head -c 500 || echo "Set LAMBDA_CLOUD_API_KEY"', [
         ("instances", "read", "List running Lambda GPU instances", 'curl -fsSL -u "$LAMBDA_CLOUD_API_KEY:" "https://cloud.lambdalabs.com/api/v1/instances"'),
         ("types", "read", "List available GPU instance types & regions", 'curl -fsSL -u "$LAMBDA_CLOUD_API_KEY:" "https://cloud.lambdalabs.com/api/v1/instance-types" | head -c 1500'),
     ]),
    ("vastai", "vast://", "ai", "Vast.ai GPU marketplace CLI driver for instances & offers", ["vastai"],
     "vastai show instances", [
         ("instances", "read", "List active Vast.ai GPU rentals", "vastai show instances"),
         ("search", "read", "Search cheap GPU offers matching payload", 'vastai search offers "${TAPY_PAYLOAD:-num_gpus=1 verified=True}" | head -n 20'),
         ("destroy", "destructive", "Destroy Vast.ai instance ID in target", 'vastai destroy instance "$TAPY_TARGET"'),
     ]),
    ("pinecone", "pinecone://", "data", "Pinecone managed vector database REST API driver", ["curl", "$PINECONE_API_KEY"],
     'test -n "$PINECONE_API_KEY" && curl -fsSL -H "Api-Key: $PINECONE_API_KEY" "https://api.pinecone.io/indexes" | head -c 500 || echo "Set PINECONE_API_KEY"', [
         ("indexes", "read", "List Pinecone vector indexes", 'curl -fsSL -H "Api-Key: $PINECONE_API_KEY" "https://api.pinecone.io/indexes"'),
         ("delete_index", "destructive", "Delete Pinecone index named in target", 'curl -fsSL -X DELETE -H "Api-Key: $PINECONE_API_KEY" "https://api.pinecone.io/indexes/$TAPY_TARGET"'),
     ]),
    ("weaviate", "weaviate://", "data", "Weaviate vector database REST API driver for schema & readiness", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/v1/.well-known/ready"', [
         ("schema", "read", "Read Weaviate class schema", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/v1/schema"'),
         ("meta", "read", "Read Weaviate node metadata & modules", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/v1/meta"'),
     ]),
    ("milvus", "milvus://", "data", "Milvus vector database REST v2 health & collection driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9091}/healthz"', [
         ("health", "read", "Check Milvus server health", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:9091}/healthz"'),
         ("collections", "read", "List Milvus collections via REST v2", 'curl -fsSL -X POST -H "Content-Type: application/json" -d "{}" "http://${TAPY_TARGET:-127.0.0.1:19530}/v2/vectordb/collections/list"'),
     ]),
    ("typesense", "typesense://", "data", "Typesense instant search engine REST API driver", ["curl", "$TYPESENSE_API_KEY"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8108}/health"', [
         ("collections", "read", "List Typesense collections", 'curl -fsSL -H "X-TYPESENSE-API-KEY: $TYPESENSE_API_KEY" "http://${TAPY_TARGET:-127.0.0.1:8108}/collections"'),
         ("metrics", "read", "Read Typesense CPU/RAM/disk metrics", 'curl -fsSL -H "X-TYPESENSE-API-KEY: $TYPESENSE_API_KEY" "http://${TAPY_TARGET:-127.0.0.1:8108}/metrics.json"'),
         ("delete_collection", "destructive", "Delete Typesense collection named in payload", 'curl -fsSL -X DELETE -H "X-TYPESENSE-API-KEY: $TYPESENSE_API_KEY" "http://${TAPY_TARGET:-127.0.0.1:8108}/collections/$TAPY_PAYLOAD"'),
     ]),
    ("influxdb", "influx://", "data", "InfluxDB time-series CLI driver for buckets, orgs & Flux queries", ["influx"],
     "influx ping && influx bucket list", [
         ("buckets", "read", "List InfluxDB buckets", "influx bucket list"),
         ("query", "read", "Run Flux query in payload", 'influx query "$TAPY_PAYLOAD"'),
     ]),
    ("timescale", "timescale://", "data", "TimescaleDB hypertable & compression inspection driver (psql)", ["psql"],
     'psql "$TAPY_TARGET" -c "SELECT hypertable_name, num_chunks FROM timescaledb_information.hypertables;"', [
         ("hypertables", "read", "List TimescaleDB hypertables & chunks", 'psql "$TAPY_TARGET" -c "SELECT hypertable_name, num_chunks, compression_enabled FROM timescaledb_information.hypertables;"'),
         ("jobs", "read", "List TimescaleDB background policy jobs", 'psql "$TAPY_TARGET" -c "SELECT job_id, proc_name, schedule_interval FROM timescaledb_information.jobs;"'),
     ]),
    ("hasura", "hasura://", "data", "Hasura GraphQL Engine CLI driver for metadata & migrations", ["hasura"],
     "hasura version", [
         ("status", "read", "Show Hasura migration status", "hasura migrate status"),
         ("diff", "read", "Show Hasura metadata diff", "hasura metadata diff"),
         ("apply", "mutate", "Apply Hasura metadata & migrations", "hasura metadata apply && hasura migrate apply"),
     ]),
    ("convex", "convex://", "data", "Convex reactive TypeScript backend CLI driver", ["npx"],
     "npx convex --version", [
         ("tables", "read", "List Convex tables & data preview", "npx convex data"),
         ("env", "read", "List Convex environment variable names", "npx convex env list | cut -d= -f1"),
         ("deploy", "mutate", "Deploy Convex functions to production", "npx convex deploy"),
     ]),
    ("appwrite", "appwrite://", "cloud", "Appwrite open-source BaaS CLI driver", ["appwrite"],
     "appwrite --version", [
         ("databases", "read", "List Appwrite databases", "appwrite databases list"),
         ("functions", "read", "List Appwrite cloud functions", "appwrite functions list"),
     ]),
    ("pocketbase", "pocketbase://", "data", "PocketBase single-binary Go BaaS REST API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8090}/api/health"', [
         ("health", "read", "Check PocketBase health", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8090}/api/health"'),
         ("records", "read", "List records for collection named in payload", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8090}/api/collections/$TAPY_PAYLOAD/records?perPage=15"'),
     ]),
    ("directus", "directus://", "cms", "Directus headless data platform REST API driver", ["curl", "$DIRECTUS_URL", "$DIRECTUS_TOKEN"],
     'test -n "$DIRECTUS_URL" && curl -fsSL "$DIRECTUS_URL/server/ping" || echo "Set DIRECTUS_URL and DIRECTUS_TOKEN"', [
         ("collections", "read", "List Directus collections", 'curl -fsSL -H "Authorization: Bearer $DIRECTUS_TOKEN" "$DIRECTUS_URL/collections" | head -c 1500'),
         ("items", "read", "List items in collection target", 'curl -fsSL -H "Authorization: Bearer $DIRECTUS_TOKEN" "$DIRECTUS_URL/items/$TAPY_TARGET?limit=15"'),
     ]),
    ("keycloak", "keycloak://", "security", "Keycloak IAM server health & OpenID config inspection driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/realms/master/.well-known/openid-configuration" | head -c 500', [
         ("oidc", "read", "Inspect OpenID Connect discovery doc for realm in payload", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:8080}/realms/${TAPY_PAYLOAD:-master}/.well-known/openid-configuration"'),
     ]),
    ("okta", "okta://", "security", "Okta IAM REST API driver for users, apps & system logs", ["curl", "$OKTA_DOMAIN", "$OKTA_API_TOKEN"],
     'test -n "$OKTA_DOMAIN" && curl -fsSL -H "Authorization: SSWS $OKTA_API_TOKEN" "https://$OKTA_DOMAIN/api/v1/users/me" | head -c 400 || echo "Set OKTA_DOMAIN and OKTA_API_TOKEN"', [
         ("apps", "read", "List Okta applications", 'curl -fsSL -H "Authorization: SSWS $OKTA_API_TOKEN" "https://$OKTA_DOMAIN/api/v1/apps?limit=15"'),
         ("logs", "read", "List recent Okta system security logs", 'curl -fsSL -H "Authorization: SSWS $OKTA_API_TOKEN" "https://$OKTA_DOMAIN/api/v1/logs?limit=15"'),
     ]),
    ("workos", "workos://", "security", "WorkOS Enterprise SSO & Directory Sync REST API driver", ["curl", "$WORKOS_API_KEY"],
     'test -n "$WORKOS_API_KEY" && curl -fsSL -H "Authorization: Bearer $WORKOS_API_KEY" "https://api.workos.com/organizations?limit=5" | head -c 500 || echo "Set WORKOS_API_KEY"', [
         ("orgs", "read", "List WorkOS organizations", 'curl -fsSL -H "Authorization: Bearer $WORKOS_API_KEY" "https://api.workos.com/organizations?limit=15"'),
         ("connections", "read", "List WorkOS SSO connections", 'curl -fsSL -H "Authorization: Bearer $WORKOS_API_KEY" "https://api.workos.com/connections?limit=15"'),
     ]),
    ("kibana", "kibana://", "observability", "Kibana REST API driver for status, saved objects & data views", ["curl", "$KIBANA_URL"],
     'curl -fsSL "${KIBANA_URL:-http://127.0.0.1:5601}/api/status" | head -c 500', [
         ("status", "read", "Read Kibana server health & status", 'curl -fsSL "${KIBANA_URL:-http://127.0.0.1:5601}/api/status"'),
     ]),
    ("uptime-kuma", "kuma://", "observability", "Uptime Kuma status page API driver", ["curl"],
     'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:3001}/api/status-page/heartbeat/default" | head -c 500', [
         ("heartbeat", "read", "Read monitor heartbeats for status slug in payload", 'curl -fsSL "http://${TAPY_TARGET:-127.0.0.1:3001}/api/status-page/heartbeat/${TAPY_PAYLOAD:-default}"'),
     ]),
    ("statuspage", "statuspage://", "observability", "Atlassian Statuspage REST API driver for components & incidents", ["curl", "$STATUSPAGE_API_KEY"],
     'test -n "$STATUSPAGE_API_KEY" && curl -fsSL -H "Authorization: OAuth $STATUSPAGE_API_KEY" "https://api.statuspage.io/v1/pages" | head -c 500 || echo "Set STATUSPAGE_API_KEY"', [
         ("components", "read", "List components for page ID target", 'curl -fsSL -H "Authorization: OAuth $STATUSPAGE_API_KEY" "https://api.statuspage.io/v1/pages/$TAPY_TARGET/components"'),
         ("incidents", "read", "List unresolved incidents for page ID target", 'curl -fsSL -H "Authorization: OAuth $STATUSPAGE_API_KEY" "https://api.statuspage.io/v1/pages/$TAPY_TARGET/incidents/unresolved"'),
     ]),
    ("plausible", "plausible://", "observability", "Plausible Analytics REST API driver for realtime visitors & stats", ["curl", "$PLAUSIBLE_API_KEY"],
     'test -n "$PLAUSIBLE_API_KEY" && echo "Plausible API configured" || echo "Set PLAUSIBLE_API_KEY"', [
         ("realtime", "read", "Get realtime visitor count for site domain target", 'curl -fsSL -H "Authorization: Bearer $PLAUSIBLE_API_KEY" "https://plausible.io/api/v1/stats/realtime/visitors?site_id=$TAPY_TARGET"'),
         ("aggregate", "read", "Get 30-day aggregate stats for site domain target", 'curl -fsSL -H "Authorization: Bearer $PLAUSIBLE_API_KEY" "https://plausible.io/api/v1/stats/aggregate?site_id=$TAPY_TARGET&period=30d&metrics=visitors,pageviews,bounce_rate"'),
     ]),
    ("umami", "umami://", "observability", "Umami self-hosted web analytics REST API driver", ["curl", "$UMAMI_URL", "$UMAMI_TOKEN"],
     'test -n "$UMAMI_URL" && curl -fsSL -H "Authorization: Bearer $UMAMI_TOKEN" "$UMAMI_URL/api/websites" | head -c 500 || echo "Set UMAMI_URL and UMAMI_TOKEN"', [
         ("websites", "read", "List Umami tracked websites", 'curl -fsSL -H "Authorization: Bearer $UMAMI_TOKEN" "$UMAMI_URL/api/websites"'),
         ("active", "read", "Count active visitors for website ID target", 'curl -fsSL -H "Authorization: Bearer $UMAMI_TOKEN" "$UMAMI_URL/api/websites/$TAPY_TARGET/active"'),
     ]),
    ("n8n", "n8n://", "streaming", "n8n workflow automation REST API driver for workflows & executions", ["curl", "$N8N_URL", "$N8N_API_KEY"],
     'test -n "$N8N_URL" && curl -fsSL -H "X-N8N-API-KEY: $N8N_API_KEY" "$N8N_URL/api/v1/workflows?limit=10" | head -c 500 || echo "Set N8N_URL and N8N_API_KEY"', [
         ("workflows", "read", "List n8n workflows", 'curl -fsSL -H "X-N8N-API-KEY: $N8N_API_KEY" "$N8N_URL/api/v1/workflows?limit=20"'),
         ("executions", "read", "List recent n8n workflow executions", 'curl -fsSL -H "X-N8N-API-KEY: $N8N_API_KEY" "$N8N_URL/api/v1/executions?limit=15"'),
         ("activate", "mutate", "Activate n8n workflow ID in target", 'curl -fsSL -X POST -H "X-N8N-API-KEY: $N8N_API_KEY" "$N8N_URL/api/v1/workflows/$TAPY_TARGET/activate"'),
     ]),
    ("windmill", "windmill://", "streaming", "Windmill open-source scripts & workflows CLI driver (wmill)", ["wmill"],
     "wmill --version && wmill workspace", [
         ("workspaces", "read", "List configured Windmill workspaces", "wmill workspace"),
         ("run", "mutate", "Run Windmill script path in target", 'wmill script run "$TAPY_TARGET"'),
     ]),
    ("trigger-dev", "triggerdev://", "streaming", "Trigger.dev TypeScript background jobs CLI driver", ["npx"],
     "npx trigger.dev@latest --version", [
         ("deploy", "mutate", "Deploy Trigger.dev tasks", "npx trigger.dev@latest deploy"),
     ]),
    ("qstash", "qstash://", "streaming", "Upstash QStash HTTP message queue & schedules API driver", ["curl", "$QSTASH_TOKEN"],
     'test -n "$QSTASH_TOKEN" && curl -fsSL -H "Authorization: Bearer $QSTASH_TOKEN" "https://qstash.upstash.io/v2/schedules" | head -c 500 || echo "Set QSTASH_TOKEN"', [
         ("schedules", "read", "List QStash cron schedules", 'curl -fsSL -H "Authorization: Bearer $QSTASH_TOKEN" "https://qstash.upstash.io/v2/schedules"'),
         ("dlq", "read", "Inspect QStash dead-letter queue messages", 'curl -fsSL -H "Authorization: Bearer $QSTASH_TOKEN" "https://qstash.upstash.io/v2/dlq"'),
     ]),
    ("backblaze", "b2://", "storage", "Backblaze B2 cloud object storage CLI driver", ["b2"],
     "b2 account get", [
         ("buckets", "read", "List Backblaze B2 buckets", "b2 bucket list"),
         ("ls", "read", "List files in B2 bucket target", 'b2 ls "$TAPY_TARGET" | head -n 40'),
     ]),
    ("wasabi", "wasabi://", "storage", "Wasabi S3-compatible hot cloud storage driver (aws s3)", ["aws"],
     "aws s3 ls --endpoint-url https://s3.wasabisys.com", [
         ("ls", "read", "List Wasabi buckets or objects in target", 'aws s3 ls "s3://$TAPY_TARGET" --endpoint-url https://s3.wasabisys.com'),
     ]),
    ("dropbox", "dropbox://", "storage", "Dropbox REST API v2 driver for space usage & folder listings", ["curl", "$DROPBOX_TOKEN"],
     'test -n "$DROPBOX_TOKEN" && curl -fsSL -X POST -H "Authorization: Bearer $DROPBOX_TOKEN" "https://api.dropboxapi.com/2/users/get_space_usage" || echo "Set DROPBOX_TOKEN"', [
         ("ls", "read", "List Dropbox folder path in target", 'curl -fsSL -X POST -H "Authorization: Bearer $DROPBOX_TOKEN" -H "Content-Type: application/json" -d "{\\"path\\":\\"$TAPY_TARGET\\",\\"limit\\":20}" "https://api.dropboxapi.com/2/files/list_folder"'),
     ]),
    ("box", "box://", "storage", "Box Enterprise Storage REST API driver", ["curl", "$BOX_ACCESS_TOKEN"],
     'test -n "$BOX_ACCESS_TOKEN" && curl -fsSL -H "Authorization: Bearer $BOX_ACCESS_TOKEN" "https://api.box.com/2.0/users/me" | head -c 400 || echo "Set BOX_ACCESS_TOKEN"', [
         ("items", "read", "List items in Box folder ID target (default 0 root)", 'curl -fsSL -H "Authorization: Bearer $BOX_ACCESS_TOKEN" "https://api.box.com/2.0/folders/${TAPY_TARGET:-0}/items?limit=20"'),
     ]),
    ("gdrive", "gdrive://", "storage", "Google Drive rclone/API quick folder listing driver", ["rclone"],
     "rclone listremotes | grep -i drive || echo 'Configure a Google Drive remote via rclone config'", [
         ("ls", "read", "List files in Google Drive remote path target", 'rclone lsf "${TAPY_TARGET:-gdrive:}" | head -n 40'),
     ]),
    ("smtp-check", "smtp://", "network", "SMTP / STARTTLS mail server banner & certificate probe driver", ["openssl"],
     'echo "SMTP probe ready — run: tapy act smtp://smtp.gmail.com:587 cert"', [
         ("cert", "read", "Inspect STARTTLS certificate on SMTP host:port target", 'echo QUIT | openssl s_client -starttls smtp -connect "$TAPY_TARGET" 2>/dev/null | openssl x509 -noout -subject -issuer -dates'),
     ]),
    ("imap-check", "imap://", "network", "IMAPS server TLS certificate & capability probe driver", ["openssl"],
     'echo "IMAPS probe ready — run: tapy act imap://imap.gmail.com:993 cert"', [
         ("cert", "read", "Inspect IMAPS TLS certificate on host:port target", 'echo ". LOGOUT" | openssl s_client -connect "$TAPY_TARGET" 2>/dev/null | openssl x509 -noout -subject -issuer -dates'),
     ]),
    ("nmap-ssl", "sslcheck://", "security", "TLS cipher & protocol audit driver via openssl s_client", ["openssl"],
     "openssl version", [
         ("tls13", "read", "Test TLS 1.3 handshake against host:port target", 'echo | openssl s_client -tls1_3 -connect "$TAPY_TARGET" 2>/dev/null | grep -E "Protocol|Cipher|Verify return"'),
     ]),
    ("macos-brew-cask", "cask://", "desktop", "Homebrew Cask macOS GUI app update & audit driver", ["brew"],
     "brew list --cask | wc -l", [
         ("list", "read", "List installed macOS GUI Cask apps", "brew list --cask"),
         ("outdated", "read", "List outdated macOS GUI Cask apps", "brew outdated --cask --greedy"),
         ("upgrade", "mutate", "Upgrade Cask app in target", 'brew upgrade --cask "$TAPY_TARGET"'),
     ]),
    ("mas", "mas://", "desktop", "Mac App Store CLI (mas) installed apps & updates driver", ["mas"],
     "mas list | head -n 25", [
         ("list", "read", "List installed Mac App Store apps", "mas list"),
         ("outdated", "read", "List available Mac App Store updates", "mas outdated"),
         ("upgrade", "mutate", "Upgrade all outdated Mac App Store apps", "mas upgrade"),
     ]),
    ("yabai", "yabai://", "desktop", "yabai macOS tiling window manager query & space control driver", ["yabai"],
     "yabai -m query --spaces", [
         ("spaces", "read", "Query macOS desktop spaces JSON", "yabai -m query --spaces"),
         ("windows", "read", "Query all managed macOS windows", "yabai -m query --windows"),
         ("balance", "mutate", "Rebalance current yabai space windows", "yabai -m space --balance"),
     ]),
    ("aerospace", "aerospace://", "desktop", "AeroSpace i3-like macOS tiling window manager CLI driver", ["aerospace"],
     "aerospace list-workspaces --all", [
         ("workspaces", "read", "List AeroSpace workspaces", "aerospace list-workspaces --all"),
         ("windows", "read", "List windows in focused or target workspace", 'aerospace list-windows ${TAPY_TARGET:+--workspace "$TAPY_TARGET"} --all'),
         ("focus", "mutate", "Switch to AeroSpace workspace target", 'aerospace workspace "$TAPY_TARGET"'),
     ]),
    ("shortcuts", "shortcuts://", "desktop", "macOS Apple Shortcuts CLI driver for listing & running shortcuts", ["shortcuts"],
     "shortcuts list | head -n 30", [
         ("list", "read", "List installed Apple Shortcuts", "shortcuts list"),
         ("run", "mutate", "Run Apple Shortcut named in target", 'shortcuts run "$TAPY_TARGET"'),
     ]),
    ("defaults", "defaults://", "desktop", "macOS NSUserDefaults preference reader driver", ["defaults"],
     'defaults read "${TAPY_TARGET:-NSGlobalDomain}" | head -n 30', [
         ("read", "read", "Read macOS defaults domain in target (optional key in payload)", 'defaults read "$TAPY_TARGET" ${TAPY_PAYLOAD:+"$TAPY_PAYLOAD"}'),
     ]),
    ("pmset", "power://", "desktop", "macOS battery, thermal & power assertions driver (pmset)", ["pmset"],
     "pmset -g batt && pmset -g therm", [
         ("battery", "read", "Show macOS battery charge & time remaining", "pmset -g batt"),
         ("assertions", "read", "Show apps preventing macOS sleep", "pmset -g assertions"),
         ("sleepnow", "mutate", "Put Mac to sleep immediately", "pmset sleepnow"),
     ]),
    ("networksetup", "wifi://", "desktop", "macOS Wi-Fi & network hardware service inspector (networksetup)", ["networksetup"],
     "networksetup -listallhardwareports", [
         ("ports", "read", "List all macOS network hardware ports", "networksetup -listallhardwareports"),
         ("dns", "read", "Show configured DNS servers for service target (default Wi-Fi)", 'networksetup -getdnsservers "${TAPY_TARGET:-Wi-Fi}"'),
         ("proxy", "read", "Show web proxy settings for service target", 'networksetup -getwebproxy "${TAPY_TARGET:-Wi-Fi}"'),
     ]),
    ("blueutil", "bluetooth://", "desktop", "macOS Bluetooth device power & paired devices CLI driver (blueutil)", ["blueutil"],
     "blueutil --paired", [
         ("paired", "read", "List paired Bluetooth devices", "blueutil --paired"),
         ("connected", "read", "List currently connected Bluetooth devices", "blueutil --connected"),
         ("connect", "mutate", "Connect to Bluetooth MAC address in target", 'blueutil --connect "$TAPY_TARGET"'),
         ("disconnect", "mutate", "Disconnect Bluetooth MAC address in target", 'blueutil --disconnect "$TAPY_TARGET"'),
     ]),
    ("diskutil", "apfs://", "desktop", "macOS diskutil & APFS container/snapshot inspector driver", ["diskutil"],
     "diskutil apfs list | head -n 40", [
         ("list", "read", "List all macOS disks & partitions", "diskutil list"),
         ("apfs", "read", "List APFS containers & volumes", "diskutil apfs list"),
         ("snapshots", "read", "List local APFS Time Machine snapshots on volume target", 'tmutil listlocalsnapshots "${TAPY_TARGET:-/}"'),
     ]),
]


def toml_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def render_toml(drv) -> str:
    did, scheme, cat, summary, reqs, intro, actions = drv
    req_str = ", ".join(reqs)
    lines = [
        f"# tapy Community Driver: {did} ({scheme})",
        f"# Category: {cat}",
        f"# Requires: {req_str}",
        f"# Install:  tapy drivers install {did}",
        "",
        f'name = "{toml_escape(did)}"',
        f'scheme = "{toml_escape(scheme)}"',
        f'summary = "{toml_escape(summary)}"',
        f'introspect = "{toml_escape(intro)}"',
        "",
    ]
    for act_name, tier, desc, cmd in actions:
        lines.append(f"[actions.{act_name}]")
        lines.append(f'tier = "{tier}"')
        lines.append(f'description = "{toml_escape(desc)}"')
        lines.append(f'cmd = "{toml_escape(cmd)}"')
        lines.append("")
    return "\n".join(lines)


def main():
    seen_ids = set()
    seen_schemes = set()
    meta_list = []

    for drv in DRIVERS_SPEC:
        did, scheme, cat, summary, reqs, intro, actions = drv
        assert did not in seen_ids, f"Duplicate driver id: {did}"
        assert scheme not in seen_schemes, f"Duplicate scheme: {scheme}"
        seen_ids.add(did)
        seen_schemes.add(scheme)

        toml_text = render_toml(drv)
        out_file = DRV_DIR / f"{did}.toml"
        out_file.write_text(toml_text, encoding="utf-8")
        meta_list.append({
            "id": did,
            "scheme": scheme,
            "category": cat,
            "summary": summary,
            "path": f"drivers/{did}.toml",
            "requires": reqs,
            "sha256": hashlib.sha256(toml_text.encode("utf-8")).hexdigest(),
        })

    print(f"Generated {len(meta_list)} TOML drivers in {DRV_DIR}")
    # Also save drivers_index.json metadata helper or directly update manifest.json via build_manifest.py
    manifest_path = ROOT / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["drivers"] = meta_list
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Updated {manifest_path} ({len(manifest['demos'])} demos, {len(manifest['drivers'])} drivers, {len(manifest['hubs'])} hubs)")


if __name__ == "__main__":
    main()
