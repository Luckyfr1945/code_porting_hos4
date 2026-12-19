package com.projectki.islandposition;

import android.content.Context;
import android.content.res.Configuration;
import dalvik.system.BaseDexClassLoader;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

public final class IslandPosition implements IXposedHookLoadPackage {
    private static final String SYSTEM_UI = "com.android.systemui";
    private static final String REPOSITORY =
        "miui.systemui.dynamicisland.data.repository.DynamicIslandSizeRepository";

    @Override
    public void handleLoadPackage(LoadPackageParam pkg) {
        if (!SYSTEM_UI.equals(pkg.packageName) || !SYSTEM_UI.equals(pkg.processName)) {
            return;
        }

        XposedHelpers.findAndHookMethod(BaseDexClassLoader.class, "findClass", String.class,
            new XC_MethodHook() {
                private boolean installed;

                @Override
                protected synchronized void afterHookedMethod(MethodHookParam call) {
                    if (installed || !REPOSITORY.equals(call.args[0])
                            || !(call.getResult() instanceof Class<?>)) {
                        return;
                    }

                    Class<?> repository = (Class<?>) call.getResult();
                    synchronized (repository) {
                        if (XposedHelpers.getAdditionalStaticField(repository, REPOSITORY) != null) {
                            installed = true;
                            return;
                        }
                        XposedHelpers.findAndHookMethod(repository, "updateCutoutY", float.class,
                            new XC_MethodHook() {
                                @Override
                                protected void beforeHookedMethod(MethodHookParam update) {
                                    Context context = (Context) XposedHelpers.getObjectField(
                                        update.thisObject, "context");
                                    if (context.getResources().getConfiguration().orientation
                                            != Configuration.ORIENTATION_PORTRAIT) {
                                        return;
                                    }
                                    float originalY = (Float) update.args[0];
                                    // 8 dp moves the anchor 22 px at the F4's current density.
                                    float offset = 8 * context.getResources().getDisplayMetrics().density;
                                    if (originalY > offset) {
                                        update.args[0] = originalY - offset;
                                        XposedBridge.log("Ki Island: Y " + originalY + " -> " + update.args[0]);
                                    }
                                }
                            });
                        XposedHelpers.setAdditionalStaticField(repository, REPOSITORY, Boolean.TRUE);
                    }
                    installed = true;
                    XposedBridge.log("Ki Island: SystemUI position hook installed");
                }
            });
    }
}
