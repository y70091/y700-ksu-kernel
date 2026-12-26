// SPDX-License-Identifier: GPL-2.0
/*
 * rtnl_guard - restrict RTM_GETLINK / RTM_GETNEIGH for untrusted application UIDs.
 *
 * Android's stock policy does not allow ordinary apps to dump the interface
 * MAC address list or the kernel neighbour (ARP) table through NETLINK_ROUTE.
 * Some vendor / custom kernels lack that filtering.  This tiny kprobe makes
 * the two dump requests fail with -EINVAL for application UIDs, without
 * touching networking for root, system or vendor daemons.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/netlink.h>
#include <uapi/linux/rtnetlink.h>

static struct kprobe rtnl_kp = {
	.symbol_name = "rtnetlink_rcv_msg",
};

static bool rtnl_guard_uid(void)
{
	uid_t uid = from_kuid_munged(current_user_ns(), current_uid());
	uid_t appid = uid % 100000;

	if (uid == 2000)		/* adb shell */
		return true;
	if (appid >= 10000 && appid <= 19999)	/* regular / isolated apps */
		return true;
	if (appid >= 90000 && appid <= 99999)	/* isolated processes */
		return true;
	return false;
}

static int rtnl_guard_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)regs->regs[1];
	u16 type;

	if (!nlh || !rtnl_guard_uid())
		return 0;

	type = READ_ONCE(nlh->nlmsg_type);
	if (type == RTM_GETLINK || type == RTM_GETNEIGH) {
		/* Turn the dump request into an invalid type: -EINVAL, no data. */
		WRITE_ONCE(nlh->nlmsg_type, 0);
	}
	return 0;
}

static int __init rtnl_guard_init(void)
{
	int ret;

	rtnl_kp.pre_handler = rtnl_guard_pre;
	ret = register_kprobe(&rtnl_kp);
	if (ret)
		pr_err("rtnl_guard: register_kprobe failed: %d\n", ret);
	else
		pr_info("rtnl_guard: active on rtnetlink_rcv_msg\n");
	return ret;
}

static void __exit rtnl_guard_exit(void)
{
	unregister_kprobe(&rtnl_kp);
	pr_info("rtnl_guard: removed\n");
}

module_init(rtnl_guard_init);
module_exit(rtnl_guard_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Restrict RTM_GETLINK/RTM_GETNEIGH for untrusted application UIDs");
