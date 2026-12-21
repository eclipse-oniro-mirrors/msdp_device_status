/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef MOTION_NAPI_ERROR_H
#define MOTION_NAPI_ERROR_H

#include <map>
#include <optional>
#include <string>

#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "util_napi.h"

namespace OHOS {
namespace Msdp {
namespace MotionError {
constexpr char PARAMETER_PREFIX[] = "Parameter error. ";

inline std::string ParameterCount(int32_t expected, size_t actual)
{
    return "Incorrect parameter count. Expected: " + std::to_string(expected) + ", Actual: " + std::to_string(actual);
}

inline std::string ParamType(int32_t index, const std::string &expected, const std::string &actual)
{
    return "Param[" + std::to_string(index) + "] type mismatch. Expected: " + expected + ", Actual: " + actual;
}
} // namespace MotionError

constexpr int32_t PERMISSION_EXCEPTION { 201 };
constexpr int32_t NO_SYSTEM_API { 202 };
constexpr int32_t PARAM_EXCEPTION { 401 };
constexpr int32_t DEVICE_EXCEPTION { 801 };
constexpr int32_t SERVICE_EXCEPTION { 31500001 };
constexpr int32_t SUBSCRIBE_EXCEPTION { 31500002 };
constexpr int32_t UNSUBSCRIBE_EXCEPTION { 31500003 };
const std::map<int32_t, std::string> ERROR_MESSAGES = {
    {PERMISSION_EXCEPTION, "Permission check failed."},
    {NO_SYSTEM_API, "not system application."},
    {PARAM_EXCEPTION, "Params check failed."},
    {DEVICE_EXCEPTION, "The device does not support this API."},
    {SERVICE_EXCEPTION, "Service exception. Possible causes: 1. A system error, such as null pointer, "
        "container-related exception; 2. N-API invocation exception, invalid N-API status."},
    {SUBSCRIBE_EXCEPTION, "Subscription failed. Possible causes: 1. Callback registration failure; "
        "2. Failed to bind native object to js wrapper; 3. N-API invocation exception, invalid N-API status; "
        "4. IPC request exception."},
    {UNSUBSCRIBE_EXCEPTION, "Unsubscription failed. Possible causes: 1. Callback failure; "
        "2. N-API invocation exception, invalid N-API status; 3. IPC request exception."}
};

napi_value CreateMotionNapiError(const napi_env &env, int32_t errorCode, const std::string &errorMsg);
std::optional<std::string> GetMotionErrMsg(int32_t errorCode);
void ThrowMotionErr(const napi_env &env, int32_t errorCode, const std::string &printMsg);
const char *GetNapiTypeName(const napi_env &env, const napi_value &value);

#define CHKRF_PARAM(env, condition, errMsg)               \
    do {                                                  \
        if (!(condition)) {                               \
            FI_HILOGE("check (" #condition ") failed");   \
            ThrowMotionErr(env, PARAM_EXCEPTION, errMsg); \
            return false;                                 \
        }                                                 \
    } while (0)
#define CHKRN_PARAM(env, condition, errMsg)               \
    do {                                                  \
        if (!(condition)) {                               \
            FI_HILOGE("check (" #condition ") failed");   \
            ThrowMotionErr(env, PARAM_EXCEPTION, errMsg); \
            return UtilNapi::GetNull(env);                \
        }                                                 \
    } while (0)
#define CHKRN_THROW(env, condition, errCode, errMsg) \
    do {                                                 \
        if (!(condition)) {                              \
            FI_HILOGE("call (" #condition ") failed");   \
            ThrowMotionErr(env, errCode, errMsg);        \
            return UtilNapi::GetNull(env);               \
        }                                                \
    } while (0)
} // namespace Msdp
} // namespae OHOS
#endif // MOTION_NAPI_ERROR_H
