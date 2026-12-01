package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServicePreflightAndEIPRequestSemantics(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.URL.Query().Get("Action")
		var response any
		switch action {
		case "DescribeInstanceTypes":
			response = map[string]any{"InstanceTypes": map[string]any{"InstanceType": []any{map[string]any{"InstanceTypeId": "ecs.test", "CpuArchitecture": "X86"}}}}
		case "DescribeAvailableResource":
			if r.URL.Query().Get("DestinationResource") == "SystemDisk" {
				response = map[string]any{"AvailableResources": map[string]any{"AvailableResource": []any{map[string]any{"Value": "cloud_essd", "MinSystemDiskSize": 40, "MaxSystemDiskSize": 200}}}}
			} else {
				response = map[string]any{"AvailableZones": map[string]any{"AvailableZone": []any{map[string]any{"ZoneId": "zone-a", "Status": "Available"}}}}
			}
		case "DescribeImages":
			response = map[string]any{"Images": map[string]any{"Image": []any{map[string]any{"ImageId": "img-1", "OSName": "Ubuntu 22.04", "Architecture": "x86_64"}}}}
		case "RunInstances":
			if r.URL.Query().Get("AllocatePublicIp") != "false" || r.URL.Query().Get("InternetMaxBandwidthOut") != "0" || r.URL.Query().Get("ClientToken") != "task-1" {
				t.Fatalf("unexpected RunInstances parameters: %v", r.URL.Query())
			}
			response = map[string]any{"InstanceId": "i-1"}
		case "AllocateEipAddress":
			if r.URL.Query().Get("Bandwidth") != "20" {
				t.Fatalf("unexpected EIP bandwidth: %v", r.URL.Query())
			}
			response = map[string]any{"AllocationId": "eip-1", "EipAddress": "203.0.113.10"}
		default:
			response = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}
	service := &Service{ECS: client, EIP: client}
	typeInfo, err := service.DescribeInstanceType(context.Background(), "cn-test", "ecs.test")
	if err != nil || typeInfo["CpuArchitecture"] != "X86" {
		t.Fatalf("instance type: %#v %v", typeInfo, err)
	}
	zones, err := service.DescribeAvailableZones(context.Background(), "cn-test", "ecs.test", "cloud_essd")
	if err != nil || len(zones) != 1 || zones[0]["ZoneId"] != "zone-a" {
		t.Fatalf("zones: %#v %v", zones, err)
	}
	images, err := service.DescribeImagesForArchitecture(context.Background(), "cn-test", "ubuntu_22", "x86_64")
	if err != nil || len(images) != 1 {
		t.Fatalf("images: %#v %v", images, err)
	}
	disks, err := service.GetSystemDiskOptions(context.Background(), "cn-test", "zone-a", "ecs.test")
	if err != nil || len(disks) != 1 || disks[0]["min"] != 40 {
		t.Fatalf("disks: %#v %v", disks, err)
	}
	result, err := service.RunInstances(context.Background(), RunRequest{RegionID: "cn-test", ZoneID: "zone-a", InstanceType: "ecs.test", ImageID: "img-1", InstanceName: "test", SecurityGroupID: "sg-1", VSwitchID: "vs-1", Bandwidth: 20, PublicIPMode: "eip", Password: "Password123!", ClientToken: "task-1"})
	if err != nil || result.InstanceID != "i-1" {
		t.Fatalf("run result: %#v %v", result, err)
	}
	allocationID, ip, err := service.AllocateEIPWithBandwidth(context.Background(), "cn-test", 20)
	if err != nil || allocationID != "eip-1" || ip != "203.0.113.10" {
		t.Fatalf("allocate EIP result: %q %q %v", allocationID, ip, err)
	}
}

func TestRunInstancesUsesPL0ForSmallESSD(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		got = append(got, q.Get("SystemDisk.Size")+"/"+q.Get("SystemDisk.Category")+"/"+q.Get("SystemDisk.PerformanceLevel"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"InstanceId":"i-1"}`))
	}))
	defer server.Close()
	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}
	service := &Service{ECS: client}
	for _, req := range []RunRequest{{DiskSize: 1, DiskCategory: "cloud_essd"}, {DiskSize: 40, DiskCategory: "cloud_essd"}, {DiskSize: 1, DiskCategory: "cloud_auto"}} {
		if _, err := service.RunInstances(context.Background(), req); err != nil {
			t.Fatal(err)
		}
	}
	if want := "1/cloud_essd/PL0,40/cloud_essd/,1/cloud_auto/"; strings.Join(got, ",") != want {
		t.Fatalf("disk parameters %v, want %s", got, want)
	}
}

func TestDescribeInstancesPaginatesAndRejectsIncompletePages(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		page := r.URL.Query().Get("PageNumber")
		if r.URL.Query().Get("PageSize") != "100" {
			t.Fatalf("unexpected page size: %s", r.URL.Query().Get("PageSize"))
		}
		items := make([]map[string]any, 0)
		if page == "1" {
			for i := 0; i < 100; i++ {
				items = append(items, map[string]any{"InstanceId": fmt.Sprintf("i-%d", i), "Status": "Running"})
			}
		} else if page == "2" {
			items = append(items, map[string]any{"InstanceId": "i-100", "Status": "Stopped"})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"TotalCount": 101, "Instances": map[string]any{"Instance": items}})
	}))
	defer server.Close()

	service := &Service{ECS: &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}}
	instances, err := service.DescribeInstances(context.Background(), "cn-test")
	if err != nil || len(instances) != 101 || calls != 2 || instances[100].ID != "i-100" {
		t.Fatalf("pagination result: count=%d calls=%d err=%v", len(instances), calls, err)
	}

	emptyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"TotalCount":1,"Instances":{"Instance":[]}}`))
	}))
	defer emptyServer.Close()
	emptyService := &Service{ECS: &RPCClient{HTTPClient: emptyServer.Client(), Endpoint: emptyServer.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}}
	if _, err := emptyService.DescribeInstances(context.Background(), "cn-test"); err == nil {
		t.Fatal("incomplete instance page was accepted")
	}
}

func TestDiskOptionsResponseNestedSupportedResources(t *testing.T) {
	root := map[string]any{"AvailableZones": map[string]any{"AvailableZone": []any{map[string]any{"AvailableResources": map[string]any{"AvailableResource": []any{map[string]any{"SupportedResources": map[string]any{"SupportedResource": []any{map[string]any{"Value": "cloud_efficiency"}}}}}}}}}}
	options := diskOptionsFromResponse(root)
	if len(options) != 1 || options[0]["value"] != "cloud_efficiency" {
		t.Fatalf("options: %#v", options)
	}
}

func TestDiskCategoryLabelsNeverRenderBlank(t *testing.T) {
	for _, category := range []string{"cloud_essd_entry", "cloud_essd", "cloud_auto", "cloud_unknown"} {
		if label := diskCategoryLabel(category); label == "" {
			t.Fatalf("disk category %q has an empty label", category)
		}
	}
	if diskCategoryLabel("cloud_auto") != "ESSD AutoPL" {
		t.Fatalf("unexpected ESSD AutoPL label: %q", diskCategoryLabel("cloud_auto"))
	}
}

func TestOutboundTrafficUsesCMSDimensionObject(t *testing.T) {
	var dimensions []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dimensions = append(dimensions, r.URL.Query().Get("Dimensions"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Code":"200","Datapoints":"[]"}`))
	}))
	defer server.Close()

	service := &Service{CMS: &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2019-01-01", Product: "Cms", AccessKey: "ak", Secret: "sk"}}
	_, _, _, _, err := service.GetOutboundTrafficDelta(context.Background(), "cn-hongkong", "i-1", "203.0.113.10", 1000, 2000)
	if err == nil {
		t.Fatal("empty CMS datapoints were accepted as a zero-traffic sample")
	}
	if !IsMetricNoDataError(err) {
		t.Fatalf("empty CMS datapoints were not classified as delayed cloud data: %v", err)
	}
	if len(dimensions) != 2 || dimensions[0] != `{"instanceId":"i-1","ip":"203.0.113.10"}` || dimensions[1] != `{"instanceId":"i-1"}` {
		t.Fatalf("unexpected CMS dimensions: %#v", dimensions)
	}
}

func TestMetricNoDataErrorDoesNotMatchRegularAPIError(t *testing.T) {
	if IsMetricNoDataError(fmt.Errorf("aliyun Throttling.User: request was denied")) {
		t.Fatal("regular API errors must not be classified as missing metric data")
	}
}

func TestMonthlyTrafficUsesHourlyCMSData(t *testing.T) {
	const hour = int64(3600 * 1000)
	startMS, endMS := hour-1, 3*hour+30*60*1000
	var minuteStart string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("Period") {
		case "3600":
			if r.URL.Query().Get("StartTime") != strconv.FormatInt(startMS, 10) || r.URL.Query().Get("EndTime") != strconv.FormatInt(endMS, 10) {
				t.Fatalf("monthly query used the wrong range: %s - %s", r.URL.Query().Get("StartTime"), r.URL.Query().Get("EndTime"))
			}
			// The bucket at 3h is the hour still in progress.
			_, _ = fmt.Fprintf(w, `{"Code":"200","Datapoints":"[{\"timestamp\":%d,\"Average\":8},{\"timestamp\":%d,\"Average\":8},{\"timestamp\":%d,\"Average\":800}]"}`, hour, 2*hour, 3*hour)
		case "60":
			minuteStart = r.URL.Query().Get("StartTime")
			_, _ = fmt.Fprintf(w, `{"Code":"200","Datapoints":"[{\"timestamp\":%d,\"Average\":8},{\"timestamp\":%d,\"Average\":8}]"}`, 3*hour, 3*hour+60*1000)
		default:
			t.Fatalf("unexpected period: %s", r.URL.Query().Get("Period"))
		}
	}))
	defer server.Close()

	service := &Service{CMS: &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2019-01-01", Product: "Cms", AccessKey: "ak", Secret: "sk"}}
	bytes, points, err := service.GetInstanceMonthlyTraffic(context.Background(), "cn-hongkong", "i-1", "203.0.113.10", startMS, endMS)
	if err != nil || points != 4 || bytes != 2*3600+2*60 {
		t.Fatalf("monthly traffic: bytes=%v points=%d err=%v", bytes, points, err)
	}
	if minuteStart != strconv.FormatInt(3*hour-1, 10) {
		t.Fatalf("minute query should start where completed hours end, got %s", minuteStart)
	}
}

func TestMonthlyTrafficCountsMinutesBeforeFirstHourCompletes(t *testing.T) {
	const hour = int64(3600 * 1000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("Period") == "3600" {
			_, _ = w.Write([]byte(`{"Code":"200","Datapoints":"[]"}`))
			return
		}
		if r.URL.Query().Get("StartTime") != strconv.FormatInt(hour-1, 10) {
			t.Fatalf("minute query used the wrong start: %s", r.URL.Query().Get("StartTime"))
		}
		_, _ = fmt.Fprintf(w, `{"Code":"200","Datapoints":"[{\"timestamp\":%d,\"Average\":80}]"}`, hour)
	}))
	defer server.Close()

	service := &Service{CMS: &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2019-01-01", Product: "Cms", AccessKey: "ak", Secret: "sk"}}
	bytes, points, err := service.GetInstanceMonthlyTraffic(context.Background(), "cn-hongkong", "i-1", "", hour-1, hour+10*60*1000)
	if err != nil || points != 1 || bytes != 600 {
		t.Fatalf("monthly traffic: bytes=%v points=%d err=%v", bytes, points, err)
	}
}

func TestInstanceFromMapSupportsCurrentECSFieldsAndNestedIPs(t *testing.T) {
	instance := instanceFromMap(map[string]any{
		"InstanceId":     "i-1",
		"InstanceName":   "demo",
		"Status":         "Running",
		"InstanceTypeId": "ecs.test",
		"CpuCoreCount":   "4",
		"MemorySizeInMB": "8192",
		"OSNameEn":       "Ubuntu 22.04",
		"EipAddress":     map[string]any{"IpAddress": []any{"203.0.113.10"}},
		"VpcAttributes":  map[string]any{"PrivateIpAddress": map[string]any{"IpAddress": []any{"172.16.0.10"}}},
	})
	if instance.InstanceType != "ecs.test" || instance.CPU != 4 || instance.Memory != 8192 || instance.OSName != "Ubuntu 22.04" {
		t.Fatalf("instance hardware fields were not parsed: %#v", instance)
	}
	if instance.PublicIP != "203.0.113.10" || instance.PrivateIP != "172.16.0.10" {
		t.Fatalf("nested IP fields were not parsed: %#v", instance)
	}
}

func TestHongKongCountsAsOverseasCDTRegion(t *testing.T) {
	if !overseasRegion("cn-hongkong") || overseasRegion("cn-shanghai") || !overseasRegion("ap-southeast-1") {
		t.Fatal("CDT region classification is incorrect")
	}
}

func TestGetBillingDetailsFallsBackToDailyBillingItemsAndPaginates(t *testing.T) {
	var mu sync.Mutex
	requests := make([]url.Values, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		mu.Lock()
		requests = append(requests, query)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if query.Get("Action") == "DescribeSplitItemBill" {
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "Success", "Data": map[string]any{"Items": []map[string]any{}}})
			return
		}
		item := map[string]any{
			"BillingDate":      "2026-08-01",
			"ProductName":      "云服务器 ECS",
			"ProductCode":      "ecs",
			"ProductDetail":    "按量付费 ECS 计算资源",
			"BillingItem":      "计算资源",
			"BillingItemCode":  "instance",
			"BillingType":      "按量付费",
			"SubscriptionType": "PayAsYouGo",
			"PretaxAmount":     "1.25",
			"Currency":         "CNY",
			"InstanceID":       "i-1",
			"Usage":            "24",
			"UsageUnit":        "小时",
		}
		data := map[string]any{"Items": []map[string]any{item}}
		if query.Get("NextToken") == "" {
			data["NextToken"] = "next-page"
		} else {
			item["BillingItem"] = "云盘"
			item["BillingItemCode"] = "disk"
			item["PretaxAmount"] = "0.25"
		}
		response := map[string]any{"Code": "Success", "Data": data}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	service := &Service{BSS: &RPCClient{
		Endpoint:   server.URL,
		Version:    "2017-12-14",
		Product:    "BssOpenApi",
		AccessKey:  "ak",
		Secret:     "secret",
		HTTPClient: server.Client(),
	}}
	details, err := service.GetBillingDetails(context.Background(), "china", "2026-08", "2026-08-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 2 || details[0].Date != "2026-08-01" || details[0].ProductDetail != "按量付费 ECS 计算资源" {
		t.Fatalf("unexpected billing details: %#v", details)
	}
	itemsByCode := map[string]BillingDetail{}
	for _, detail := range details {
		itemsByCode[detail.BillingItemCode] = detail
	}
	if item := itemsByCode["instance"]; item.Amount != 1.25 || item.Usage != 24 || item.Unit != "小时" {
		t.Fatalf("instance billing item was not parsed: %#v", item)
	}
	if item := itemsByCode["disk"]; item.Amount != 0.25 || item.BillingItem != "云盘" {
		t.Fatalf("disk billing item was not parsed: %#v", item)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("billing API calls=%d, want 3", len(requests))
	}
	if got := requests[0].Get("Action"); got != "DescribeSplitItemBill" {
		t.Fatalf("split bill action=%q, want DescribeSplitItemBill", got)
	}
	if got := requests[0].Get("IsBillingItem"); got != "" {
		t.Fatalf("split bill unexpectedly received IsBillingItem=%q", got)
	}
	for page, request := range requests[1:] {
		if got := request.Get("Action"); got != "DescribeInstanceBill" {
			t.Fatalf("page %d action=%q, want DescribeInstanceBill", page+1, got)
		}
		if got := request.Get("Granularity"); got != "DAILY" {
			t.Fatalf("page %d granularity=%q, want DAILY", page+1, got)
		}
		if got := request.Get("BillingCycle"); got != "2026-08" {
			t.Fatalf("page %d billing cycle=%q", page+1, got)
		}
		if got := request.Get("BillingDate"); got != "2026-08-01" {
			t.Fatalf("page %d billing date=%q", page+1, got)
		}
		if got := request.Get("IsBillingItem"); got != "true" {
			t.Fatalf("page %d billing item flag=%q", page+1, got)
		}
		if got := request.Get("IsHideZeroCharge"); got != "true" {
			t.Fatalf("page %d hide zero charge=%q", page+1, got)
		}
		if got := request.Get("MaxResults"); got != "300" {
			t.Fatalf("page %d max results=%q", page+1, got)
		}
	}
	if got := requests[1].Get("NextToken"); got != "" {
		t.Fatalf("first page next token=%q", got)
	}
	if got := requests[2].Get("NextToken"); got != "next-page" {
		t.Fatalf("second page next token=%q", got)
	}
}

func TestGetBillingDetailsUsesSplitBillWhenAvailable(t *testing.T) {
	var mu sync.Mutex
	actions := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.URL.Query().Get("Action")
		mu.Lock()
		actions = append(actions, action)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		data := map[string]any{"Items": []map[string]any{{
			"BillingDate":     "2026-08-01",
			"ProductName":     "对象存储 OSS",
			"BillingItem":     "存储容量",
			"BillingItemCode": "storage",
			"PretaxAmount":    "0.30",
			"Currency":        "CNY",
		}}}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": "Success", "Data": data})
	}))
	defer server.Close()

	service := &Service{BSS: &RPCClient{
		Endpoint:   server.URL,
		Version:    "2017-12-14",
		Product:    "BssOpenApi",
		AccessKey:  "ak",
		Secret:     "secret",
		HTTPClient: server.Client(),
	}}
	details, err := service.GetBillingDetails(context.Background(), "china", "2026-08", "2026-08-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 || details[0].ProductName != "对象存储 OSS" || details[0].Amount != 0.30 {
		t.Fatalf("unexpected split fallback details: %#v", details)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(actions) != 1 || actions[0] != "DescribeSplitItemBill" {
		t.Fatalf("unexpected primary actions: %#v", actions)
	}
}

func TestGetBillingDetailsUsesInstanceBillWhenSplitBillIsUnavailable(t *testing.T) {
	var mu sync.Mutex
	actions := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.URL.Query().Get("Action")
		mu.Lock()
		actions = append(actions, action)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if action == "DescribeSplitItemBill" {
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "OperationDenied", "Message": "split bill unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": "Success", "Data": map[string]any{"Items": []map[string]any{{
			"BillingDate":     "2026-08-01",
			"ProductName":     "云服务器 ECS",
			"BillingItem":     "计算资源",
			"BillingItemCode": "instance",
			"PretaxAmount":    "0.42",
			"Currency":        "CNY",
		}}}})
	}))
	defer server.Close()

	service := &Service{BSS: &RPCClient{
		Endpoint:   server.URL,
		Version:    "2017-12-14",
		Product:    "BssOpenApi",
		AccessKey:  "ak",
		Secret:     "secret",
		HTTPClient: server.Client(),
	}}
	details, err := service.GetBillingDetails(context.Background(), "china", "2026-08", "2026-08-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 || details[0].BillingItemCode != "instance" || details[0].Amount != 0.42 {
		t.Fatalf("unexpected instance fallback details: %#v", details)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(actions) != 2 || actions[0] != "DescribeSplitItemBill" || actions[1] != "DescribeInstanceBill" {
		t.Fatalf("unexpected fallback actions: %#v", actions)
	}
}

func TestBillingDetailPreservesConfigurationAndServicePeriod(t *testing.T) {
	detail := billingDetailFromMap(map[string]any{
		"BillingDate":       "2026-08-02",
		"ProductName":       "云服务器 ECS",
		"BillingItem":       "系统盘大小",
		"Usage":             "50",
		"UsageUnit":         "GiB",
		"InstanceConfig":    "系统盘：2 GiB",
		"ServicePeriod":     "86400",
		"ServicePeriodUnit": "秒",
	}, "", "CNY", "2026-08-02")

	if detail.InstanceConfig != "系统盘：2 GiB" || detail.ServicePeriod != 86400 || detail.ServicePeriodUnit != "秒" {
		t.Fatalf("billing metadata was lost: %#v", detail)
	}
}

func TestDescribeBillingResourcesMapsSystemDiskAndEIP(t *testing.T) {
	requests := make([]url.Values, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		requests = append(requests, query)
		w.Header().Set("Content-Type", "application/json")
		switch query.Get("Action") {
		case "DescribeDisks":
			_ = json.NewEncoder(w).Encode(map[string]any{"Disks": map[string]any{"Disk": []map[string]any{{"Type": "system", "Size": 2, "Category": "cloud_auto", "Status": "In_use"}}}})
		case "DescribeEipAddresses":
			_ = json.NewEncoder(w).Encode(map[string]any{"EipAddresses": map[string]any{"EipAddress": []map[string]any{{"AllocationId": "eip-1", "Status": "InUse", "Bandwidth": "200"}}}})
		default:
			t.Fatalf("unexpected action: %s", query.Get("Action"))
		}
	}))
	defer server.Close()

	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}
	resources, err := (&Service{ECS: client, EIP: client}).DescribeBillingResources(context.Background(), "cn-hongkong", []string{"i-1"})
	if err != nil {
		t.Fatal(err)
	}
	instance := resources["i-1"]
	if instance.SystemDisk == nil || instance.SystemDisk.Size != 2 || instance.SystemDisk.Category != "cloud_auto" {
		t.Fatalf("unexpected system disk: %#v", instance)
	}
	eip := resources["eip-1"]
	if eip.EIP == nil || eip.EIP.Count != 1 || eip.EIP.Bandwidth != 200 || eip.EIP.Status != "InUse" {
		t.Fatalf("unexpected eip: %#v", eip)
	}
	if len(requests) != 2 || requests[0].Get("InstanceId") != "i-1" || requests[1].Get("InstanceId") != "i-1" || requests[1].Get("InstanceType") != "EcsInstance" {
		t.Fatalf("unexpected resource lookup requests: %#v", requests)
	}
}

func TestDescribeInstancePublicNetworksMapsEIPBandwidth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Action") != "DescribeEipAddresses" || r.URL.Query().Get("InstanceId") != "i-1" {
			t.Fatalf("unexpected EIP request: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"EipAddresses": map[string]any{"EipAddress": []map[string]any{{"AllocationId": "eip-1", "IpAddress": "203.0.113.20", "Bandwidth": "200"}}}})
	}))
	defer server.Close()

	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2016-04-28", Product: "Vpc", AccessKey: "ak", Secret: "sk"}
	networks, err := (&Service{EIP: client}).DescribeInstancePublicNetworks(context.Background(), "cn-hongkong", []string{"i-1"})
	if err != nil {
		t.Fatal(err)
	}
	network, ok := networks["i-1"]
	if !ok || network.AllocationID != "eip-1" || network.Address != "203.0.113.20" || network.Bandwidth != 200 {
		t.Fatalf("unexpected network: %#v", networks)
	}
}

func TestDescribeEIPAndAllocateEIPLike(t *testing.T) {
	var allocate url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		var response any
		switch query.Get("Action") {
		case "DescribeEipAddresses":
			if query.Get("AllocationId") == "eip-missing" {
				response = map[string]any{"EipAddresses": map[string]any{"EipAddress": []any{}}}
				break
			}
			response = map[string]any{"EipAddresses": map[string]any{"EipAddress": []any{map[string]any{
				"AllocationId": "eip-1", "IpAddress": "203.0.113.10", "Status": "InUse", "InstanceId": "i-1",
				"Bandwidth": "50", "InternetChargeType": "PayByBandwidth", "ChargeType": "PostPaid", "ISP": "BGP_PRO",
				"BandwidthPackageId": "", "ResourceGroupId": "rg-1", "DeletionProtection": false,
			}}}}
		case "AllocateEipAddress":
			allocate = query
			response = map[string]any{"AllocationId": "eip-2", "EipAddress": "198.51.100.20"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2016-04-28", Product: "Vpc", AccessKey: "ak", Secret: "sk"}
	service := &Service{EIP: client}
	eip, err := service.DescribeEIP(context.Background(), "cn-test", "eip-1")
	if err != nil {
		t.Fatal(err)
	}
	want := EIPDetail{AllocationID: "eip-1", Address: "203.0.113.10", Status: "InUse", InstanceID: "i-1", Bandwidth: 50, InternetChargeType: "PayByBandwidth", ChargeType: "PostPaid", ISP: "BGP_PRO", ResourceGroupID: "rg-1"}
	if *eip != want {
		t.Fatalf("eip=%#v\nwant=%#v", *eip, want)
	}
	if _, err := service.DescribeEIP(context.Background(), "cn-test", "eip-missing"); !IsNotFound(err) {
		t.Fatalf("missing EIP error=%v, want not found", err)
	}

	allocationID, ip, err := service.AllocateEIPLike(context.Background(), "cn-test", *eip)
	if err != nil || allocationID != "eip-2" || ip != "198.51.100.20" {
		t.Fatalf("allocate: %q %q %v", allocationID, ip, err)
	}
	for key, value := range map[string]string{"Bandwidth": "50", "InternetChargeType": "PayByTraffic", "InstanceChargeType": "PostPaid", "ISP": "BGP_PRO", "ResourceGroupId": "rg-1"} {
		if allocate.Get(key) != value {
			t.Fatalf("AllocateEipAddress %s=%q, want %q (all: %v)", key, allocate.Get(key), value, allocate)
		}
	}
}

func TestAssociateEIPBindsToECSInstance(t *testing.T) {
	var associate url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		associate = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"RequestId":"r"}`))
	}))
	defer server.Close()

	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2016-04-28", Product: "Vpc", AccessKey: "ak", Secret: "sk"}
	if err := (&Service{EIP: client}).AssociateEIP(context.Background(), "cn-test", "eip-1", "i-1"); err != nil {
		t.Fatal(err)
	}
	// Alibaba Cloud rejects "Ecs" with InvalidParameter.InstanceTypeNotSupport.
	if associate.Get("Action") != "AssociateEipAddress" || associate.Get("InstanceType") != "EcsInstance" || associate.Get("InstanceId") != "i-1" {
		t.Fatalf("AssociateEipAddress params=%v", associate)
	}
}

// fakeNetworkCloud models the VPC and security group APIs. A created VPC or
// vSwitch reports Pending for its first status query, and CreateDefaultVSwitch
// fails with IncorrectVpcStatus while the VPC is still Pending, as Alibaba
// Cloud does.
type fakeNetworkCloud struct {
	mu          sync.Mutex
	vpcs        []map[string]any
	vswitches   []map[string]any
	groups      []map[string]any
	pendingLeft map[string]int
	actions     []string
	rule        url.Values
}

func (f *fakeNetworkCloud) status(id string) string {
	if f.pendingLeft[id] > 0 {
		f.pendingLeft[id]--
		return "Pending"
	}
	return "Available"
}

func (f *fakeNetworkCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	action := q.Get("Action")
	f.actions = append(f.actions, action)
	var response any = map[string]any{}
	withStatus := func(items []map[string]any, idKey, id string) []any {
		out := []any{}
		for _, item := range items {
			if id != "" && item[idKey] != id {
				continue
			}
			copied := map[string]any{}
			for k, v := range item {
				copied[k] = v
			}
			copied["Status"] = f.status(item[idKey].(string))
			out = append(out, copied)
		}
		return out
	}
	switch action {
	case "DescribeVpcs":
		response = map[string]any{"Vpcs": map[string]any{"Vpc": withStatus(f.vpcs, "VpcId", q.Get("VpcId"))}}
	case "CreateDefaultVpc":
		f.vpcs = append(f.vpcs, map[string]any{"VpcId": "vpc-default", "IsDefault": true})
		f.pendingLeft["vpc-default"] = 2
		response = map[string]any{"VpcId": "vpc-default"}
	case "DescribeVSwitches":
		items := []map[string]any{}
		for _, vswitch := range f.vswitches {
			if (q.Get("VpcId") == "" || vswitch["VpcId"] == q.Get("VpcId")) && (q.Get("ZoneId") == "" || vswitch["ZoneId"] == q.Get("ZoneId")) {
				items = append(items, vswitch)
			}
		}
		response = map[string]any{"VSwitches": map[string]any{"VSwitch": withStatus(items, "VSwitchId", q.Get("VSwitchId"))}}
	case "CreateDefaultVSwitch":
		if f.pendingLeft["vpc-default"] > 0 {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "IncorrectVpcStatus", "Message": "Current VPC status does not support this operation."})
			return
		}
		f.vswitches = append(f.vswitches, map[string]any{"VSwitchId": "vsw-default", "VpcId": "vpc-default", "ZoneId": q.Get("ZoneId"), "IsDefault": true})
		f.pendingLeft["vsw-default"] = 1
		response = map[string]any{"VSwitchId": "vsw-default"}
	case "DescribeSecurityGroups":
		response = map[string]any{"SecurityGroups": map[string]any{"SecurityGroup": withStatus(f.groups, "SecurityGroupId", "")}}
	case "CreateSecurityGroup":
		f.groups = append(f.groups, map[string]any{"SecurityGroupId": "sg-new", "SecurityGroupName": q.Get("SecurityGroupName")})
		response = map[string]any{"SecurityGroupId": "sg-new"}
	case "AuthorizeSecurityGroup":
		f.rule = q
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (f *fakeNetworkCloud) service(t *testing.T) *Service {
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	client := &RPCClient{HTTPClient: server.Client(), Endpoint: server.URL, Version: "2014-05-26", Product: "Ecs", AccessKey: "ak", Secret: "sk"}
	return &Service{ECS: client, VPC: client, NetworkPollInterval: time.Millisecond}
}

func (f *fakeNetworkCloud) called(action string) bool {
	for _, item := range f.actions {
		if item == action {
			return true
		}
	}
	return false
}

func TestPrepareNetworkCreatesDefaultNetworkAndWaitsUntilReady(t *testing.T) {
	cloud := &fakeNetworkCloud{pendingLeft: map[string]int{}}
	service := cloud.service(t)
	vpc, vswitch, sg, err := service.PrepareNetworkForPort(context.Background(), "cn-test", "192.168.0.0/16", "zone-a", "192.0.2.10/32", 22)
	if err != nil || vpc != "vpc-default" || vswitch != "vsw-default" || sg != "sg-new" {
		t.Fatalf("prepare network: vpc=%q vswitch=%q sg=%q err=%v (actions %v)", vpc, vswitch, sg, err, cloud.actions)
	}
	if cloud.called("CreateVpc") || cloud.called("CreateVSwitch") {
		t.Fatalf("created a non-default network: %v", cloud.actions)
	}
	if rule := cloud.rule; rule.Get("IpProtocol") != "all" || rule.Get("PortRange") != "-1/-1" || rule.Get("SourceCidrIp") != "0.0.0.0/0" {
		t.Fatalf("unexpected security group rule: %v", rule)
	}
}

func TestPrepareNetworkReusesExistingDefaultNetwork(t *testing.T) {
	cloud := &fakeNetworkCloud{
		pendingLeft: map[string]int{},
		vpcs:        []map[string]any{{"VpcId": "vpc-other", "IsDefault": false}, {"VpcId": "vpc-default", "IsDefault": true}},
		vswitches: []map[string]any{
			{"VSwitchId": "vsw-other-zone", "VpcId": "vpc-default", "ZoneId": "zone-b", "IsDefault": true},
			{"VSwitchId": "vsw-full", "VpcId": "vpc-default", "ZoneId": "zone-a", "AvailableIpAddressCount": 0},
			{"VSwitchId": "vsw-default", "VpcId": "vpc-default", "ZoneId": "zone-a", "IsDefault": true, "AvailableIpAddressCount": 200},
		},
		groups: []map[string]any{{"SecurityGroupId": "sg-old", "SecurityGroupName": "ecs-controller"}},
	}
	service := cloud.service(t)
	vpc, vswitch, sg, err := service.PrepareNetworkForPort(context.Background(), "cn-test", "192.168.0.0/16", "zone-a", "192.0.2.10/32", 22)
	if err != nil || vpc != "vpc-default" || vswitch != "vsw-default" || sg != "sg-old" {
		t.Fatalf("prepare network: vpc=%q vswitch=%q sg=%q err=%v", vpc, vswitch, sg, err)
	}
	for _, action := range cloud.actions {
		if strings.HasPrefix(action, "Create") || action == "AuthorizeSecurityGroup" {
			t.Fatalf("created %s although the default network exists: %v", action, cloud.actions)
		}
	}
}
